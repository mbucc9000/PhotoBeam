<img src="icon.png" width="80" align="right" alt="">

# PhotoBeam

An iOS 6 app that moves photos and videos from an old iPhone or iPod touch to a newer phone over Wi-Fi. The old device serves a web page; on the new phone you open it in Safari and tap Save Photos, and everything goes straight into Photos. Nothing to install on the new phone.

## Features

- Open PhotoBeam and type the address it shows (like `http://192.168.1.20`) into Safari on the other phone, on the same Wi-Fi.
- No pairing by default: while Sharing is on, any phone on the same Wi-Fi can open the page. Ask Before Connecting (in the app's Settings) brings back the Allow prompt and 4-digit code.
- A phone-sized page: albums, a photo grid, a swipe viewer, videos that play in the page.
- Save Photos puts photos and videos straight into the new phone's Photos through the share sheet. Save All New grabs what isn't on that phone yet.
- No setup: the page moves itself to a secure address with a normal Let's Encrypt certificate (`<id>.pb.marcusisthebest.org`, pointing at the device's own Wi-Fi address), which Safari needs for saving many items at once. Falls back to one-at-a-time saving where that isn't possible.
- Delete from the old device after saving. Nothing is deleted until you confirm on the old device.
- Uploads the other way into the Camera Roll (JPEG, PNG, GIF, MOV, MP4 or M4V that plays on iOS 6).
- Only devices on your Wi-Fi can connect.

## How to use

1. Open PhotoBeam (the Save Photos icon) on the old iPhone or iPod touch. Sharing is on.
2. On the new phone, type the address it shows into Safari, on the same Wi-Fi.
3. Tap Save Photos, then Save All New (or Choose Photos), then Save. They go into Photos.
4. When the page asks, tap Delete to free up space on the old device, and confirm there.

## Requirements

- Jailbroken iOS 6 (tested on iPod touch 5 with iOS 6.1.3, saving to an iPhone on iOS 26)

## Install

In Cydia, add `https://mbucc9000.github.io/slopkit/` and install **PhotoBeam**. Or download the `.deb` from [Releases](../../releases) and install it with `dpkg -i`.

## Building

[Theos](https://theos.dev) with the iOS 6.1 SDK: `make package FINALPACKAGE=1` in `app/`. `sh tests/host/run.sh` runs the HTTP, ZIP and certificate tests on Linux (needs gcc, python3, unzip and the openssl command), and `PhotoBeam --selftest` runs the core tests on the device. `tools/mock_portal.py` (needs Pillow) serves the web page with made-up photos. The certificate service is in `photobeam-certs/`.

## License

MIT.
