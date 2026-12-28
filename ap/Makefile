include $(TOPDIR)/rules.mk

PKG_NAME:=appgate
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

PKG_LICENSE:=MIT
PKG_MAINTAINER:=OpenWrt AppGate Community

PKG_BUILD_DEPENDS:=golang/host
PKG_BUILD_PARALLEL:=1
PKG_USE_MIPS16:=0

GO_PKG:=github.com/openwrt-appgate/appgate
GO_PKG_BUILD_PKG:=github.com/openwrt-appgate/appgate/cmd/appgated
GO_PKG_LDFLAGS:=-s -w
GO_PKG_LDFLAGS_X:=main.version=$(PKG_VERSION)-$(PKG_RELEASE)

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

define Package/appgate
  SECTION:=net
  CATEGORY:=Network
  TITLE:=OpenWrt AppGate (Grant API + SOCKS5 + HTTP CONNECT)
  DEPENDS:=$(GO_ARCH_DEPENDS) +firewall4 +nftables-json +jshn
endef

define Package/appgate/description
  Default-deny nftables forward gatekeeper with a persistent Go Grant API
  (4-tuple and 5-tuple), authenticated SOCKS5 proxy, and authenticated HTTP
  CONNECT proxy for generic OpenWrt 23.05+ access points.
endef

define Package/appgate/conffiles
/etc/config/appgate
/etc/appgate-allow.nft
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./go.mod ./cmd ./internal $(PKG_BUILD_DIR)/
endef

define Package/appgate/install
	$(call GoPackage/Package/Install/Bin,$(1))
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/etc/hotplug.d/firewall
	$(INSTALL_CONF) ./files/appgate.config $(1)/etc/config/appgate
	$(INSTALL_CONF) ./files/appgate-allow.nft $(1)/etc/appgate-allow.nft
	$(INSTALL_BIN) ./files/appgate.init $(1)/etc/init.d/appgate
	$(INSTALL_BIN) ./files/99-appgate.hotplug $(1)/etc/hotplug.d/firewall/99-appgate
endef

define Package/appgate/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	/etc/init.d/appgate stop >/dev/null 2>&1 || true
	/etc/init.d/appgate disable >/dev/null 2>&1 || true
}
exit 0
endef

$(eval $(call GoBinPackage,appgate))
$(eval $(call BuildPackage,appgate))
