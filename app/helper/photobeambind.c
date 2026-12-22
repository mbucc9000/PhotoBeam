// photobeambind: PhotoBeam's port 80/443 helper, installed setuid root (root:wheel 4755) by the package's postinst.
// Ports below 1024 need root, so this binds <ipv4>:80 (or :443 for the secure address), listens, hands the listening socket to the app over fd 3
// (a unix socket the app made with socketpair) and exits. That is all it does: it never execs anything, reads no
// environment, opens no files and prints nothing. Root is given up right after the bind.
// The socket itself is made under the caller's user id, so the kernel's rule that one user can't take a port
// another user is listening on still applies (a root socket with SO_REUSEADDR could bind <ip>:80 right under some
// other user's *:80 server and take its traffic); root is used for the bind call only.
//   photobeambind <dotted-quad IPv4 address of this device's Wi-Fi interface, en0> [80|443]
// Exit codes: 0 ok, 2 usage, 3 bad address (or not en0's), 4 fd 3 is not a unix stream socket, 5 socket/setsockopt
// failed, 6 port busy, 7 bind failed otherwise, 8 listen failed, 9 sending the socket failed, 10 not running as
// root, 11 could not change or give up root.
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#define PB_PARENT_FD 3
#define PB_BACKLOG 64

// "a.b.c.d" with only digits and dots, then inet_pton; no 0.0.0.0, loopback, link-local, multicast or broadcast.
static int pb_parse_ipv4(const char *s, struct in_addr *out) {
	size_t len = 0;
	int dots = 0;
	for (; s[len] != 0; len++) {
		if (len >= 15) return -1;
		if (s[len] == '.') dots++;
		else if (s[len] < '0' || s[len] > '9') return -1;
	}
	if (len < 7 || dots != 3) return -1;
	if (inet_pton(AF_INET, s, out) != 1) return -1;
	uint32_t h = ntohl(out->s_addr);
	if ((h >> 24) == 0 || (h >> 24) == 127) return -1;    // 0.0.0.0/8, loopback
	if ((h >> 16) == 0xA9FEu) return -1;                  // 169.254.0.0/16
	if ((h >> 28) >= 0xEu) return -1;                     // multicast, reserved, 255.255.255.255
	return 0;
}

// The address must be the Wi-Fi interface's own (en0), not cellular, VPN or any other interface's.
static int pb_is_wifi_address(const struct in_addr *addr) {
	struct ifaddrs *list = NULL, *a;
	int found = 0;
	if (getifaddrs(&list) != 0) return 0;
	for (a = list; a != NULL && !found; a = a->ifa_next) {
		struct sockaddr_in sin;
		if (a->ifa_name == NULL || strcmp(a->ifa_name, "en0") != 0) continue;
		if (a->ifa_addr == NULL || a->ifa_addr->sa_family != AF_INET) continue;
		memcpy(&sin, a->ifa_addr, sizeof sin);
		if (sin.sin_addr.s_addr == addr->s_addr) found = 1;
	}
	freeifaddrs(list);
	return found;
}

// fd 3 must be a connected unix stream socket (the app's socketpair end), checked BEFORE any new fd is made so
// a closed fd 3 can't be filled by our own socket.
static int pb_check_parent_fd(void) {
	struct stat st;
	if (fstat(PB_PARENT_FD, &st) != 0 || !S_ISSOCK(st.st_mode)) return -1;
	struct sockaddr_storage ss;
	socklen_t sl = sizeof ss;
	memset(&ss, 0, sizeof ss);
	if (getsockname(PB_PARENT_FD, (struct sockaddr *)&ss, &sl) != 0 || ss.ss_family != AF_UNIX) return -1;
	int type = 0;
	socklen_t tl = sizeof type;
	if (getsockopt(PB_PARENT_FD, SOL_SOCKET, SO_TYPE, &type, &tl) != 0 || type != SOCK_STREAM) return -1;
	return 0;
}

static int pb_send_fd(int fd) {
	char byte = 'P';
	struct iovec iov;
	iov.iov_base = &byte;
	iov.iov_len = 1;
	union {
		struct cmsghdr hdr;
		unsigned char buf[CMSG_SPACE(sizeof(int))];
	} ctl;
	memset(&ctl, 0, sizeof ctl);
	struct msghdr msg;
	memset(&msg, 0, sizeof msg);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = ctl.buf;
	msg.msg_controllen = CMSG_SPACE(sizeof(int));
	struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
	c->cmsg_level = SOL_SOCKET;
	c->cmsg_type = SCM_RIGHTS;
	c->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(c), &fd, sizeof fd);
	ssize_t n;
	do {
		n = sendmsg(PB_PARENT_FD, &msg, 0);
	} while (n < 0 && errno == EINTR);
	return n == 1 ? 0 : -1;
}

int main(int argc, char *argv[]) {
	if ((argc != 2 && argc != 3) || argv[1] == NULL) return 2;
	int port = 80;                                        // only these two, never anything else
	if (argc == 3) {
		if (argv[2] != NULL && strcmp(argv[2], "80") == 0) port = 80;
		else if (argv[2] != NULL && strcmp(argv[2], "443") == 0) port = 443;
		else return 2;
	}
	struct in_addr addr;
	if (pb_parse_ipv4(argv[1], &addr) != 0) return 3;
	if (pb_check_parent_fd() != 0) return 4;
	if (geteuid() != 0) return 10;
	if (!pb_is_wifi_address(&addr)) return 3;

	int one = 1;
	// the app may be gone by the time we send: fail with EPIPE instead of dying on SIGPIPE
	(void)setsockopt(PB_PARENT_FD, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);

	// the socket is the caller's (its credential is taken when it is made): root only for the bind below
	uid_t ruid = getuid();
	if (seteuid(ruid) != 0) return 11;
	int s = socket(AF_INET, SOCK_STREAM, 0);
	if (s < 0) return 5;
	if (setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0) return 5;
	if (seteuid(0) != 0) return 11;
	struct sockaddr_in sin;
	memset(&sin, 0, sizeof sin);
	sin.sin_len = sizeof sin;
	sin.sin_family = AF_INET;
	sin.sin_port = htons((uint16_t)port);
	sin.sin_addr = addr;
	if (bind(s, (struct sockaddr *)&sin, sizeof sin) != 0) return errno == EADDRINUSE ? 6 : 7;

	// the bound socket keeps its port without root: give root up for good before doing anything else
	if (setgid(getgid()) != 0 || setuid(ruid) != 0) return 11;
	if (ruid != 0 && (setuid(0) == 0 || geteuid() == 0)) return 11;

	if (listen(s, PB_BACKLOG) != 0) return 8;
	if (pb_send_fd(s) != 0) return 9;
	close(s);
	close(PB_PARENT_FD);
	return 0;
}
