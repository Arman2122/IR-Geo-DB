# RFC-reserved and private address space — RouterOS ipv6 address-list PRIVATE (replace)
# Entries: 10
# Built:   2026-12-11 19:57:15 UTC   Release: v2026.12.11
# Sources: RFC 1918 / 5735 / 6598 / 4193
# Project: https://github.com/Arman2122/IR-Geo-DB
#
/ipv6 firewall address-list
remove [find list=PRIVATE dynamic=no]
add address=::/127 list=PRIVATE
add address=64:ff9b::/96 list=PRIVATE
add address=64:ff9b:1::/48 list=PRIVATE
add address=100::/64 list=PRIVATE
add address=2001:2::/48 list=PRIVATE
add address=2001:db8::/32 list=PRIVATE
add address=2002::/16 list=PRIVATE
add address=fc00::/7 list=PRIVATE
add address=fe80::/10 list=PRIVATE
add address=ff00::/8 list=PRIVATE
