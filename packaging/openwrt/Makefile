# OpenWrt package for subd.
#
# The Rust binary is cross-built outside the SDK (cargo with a musl target, see
# packaging/README.md) and installed here; set SUBD_BIN to it, e.g.
#   make package/subd/compile SUBD_BIN=/work/packaging/openwrt/subd-x86_64
#
# xray-core lives in the OpenWrt packages feed; drop that dependency if your
# feed does not carry it (probing then fails until test.xray_bin points to a
# binary).

include $(TOPDIR)/rules.mk

PKG_NAME:=subd
PKG_VERSION:=1.1.0
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_MAINTAINER:=Nikita <andreevnikita02@gmail.com>

# prebuilt binary per architecture, e.g. subd-x86_64, subd-aarch64
# ($(ARCH) is CONFIG_ARCH from rules.mk, not the ABI name like aarch64_generic)
SUBD_BIN ?= ./subd-$(ARCH)

include $(INCLUDE_DIR)/package.mk

define Package/subd
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Self-hosted subscription service for VPN proxy pools
  URL:=https://github.com/MLNekit/subd
  DEPENDS:=+curl +ca-bundle +xray-core
endef

define Package/subd/description
 Aggregates proxy subscription sources, verifies nodes through Xray and
 serves the working set as Clash/mihomo, sing-box, JSON or base64 subscriptions
 over a small HTTP server.
endef

define Package/subd/conffiles
/etc/config/subd
/etc/subd/config.json
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(SUBD_BIN) $(PKG_BUILD_DIR)/subd
endef

define Build/Compile
endef

define Package/subd/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/subd $(1)/usr/bin/subd
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/subd.init $(1)/etc/init.d/subd
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/subd.config $(1)/etc/config/subd
	$(INSTALL_DIR) $(1)/etc/subd/data
	$(INSTALL_CONF) ./files/config.json $(1)/etc/subd/config.json
endef

$(eval $(call BuildPackage,subd))
