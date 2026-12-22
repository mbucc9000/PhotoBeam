TARGET = iphone:clang:6.1:6.0
ARCHS = armv7

include $(THEOS)/makefiles/common.mk

APPLICATION_NAME = PhotoBeam
PhotoBeam_FILES = main.m pb_http.c pb_zip.c pb_x509.c pb_selftest.c \
	PBLog.m PBSettings.m PBNetwork.m PBTrust.m PBDeletes.m PBCert.m PBServer.m PBLibrary.m \
	PBSound.m PBAppDelegate.m PBMainViewController.m PBSettingsViewController.m
PhotoBeam_FRAMEWORKS = UIKit Foundation CoreGraphics QuartzCore AudioToolbox AssetsLibrary ImageIO Security \
	SystemConfiguration CFNetwork
PhotoBeam_OBJCFLAGS = -fobjc-arc
PhotoBeam_CFLAGS = -ffile-prefix-map=$(THEOS_PROJECT_DIR)=PhotoBeam
PhotoBeam_CODESIGN_FLAGS = -Sentitlements.plist

# setuid root helper that binds port 80 or 443 and hands the listening socket back (the postinst sets root:wheel 4755)
TOOL_NAME = photobeambind
photobeambind_FILES = helper/photobeambind.c
photobeambind_CFLAGS = -ffile-prefix-map=$(THEOS_PROJECT_DIR)=PhotoBeam
photobeambind_INSTALL_PATH = /usr/libexec

include $(THEOS_MAKE_PATH)/application.mk
include $(THEOS_MAKE_PATH)/tool.mk

# The helper turns setuid in postinst, so it must never be group-writable in the package.
after-stage::
	chmod 0755 $(THEOS_STAGING_DIR)/usr/libexec/photobeambind $(THEOS_STAGING_DIR)/Applications/PhotoBeam.app/PhotoBeam
