# turnstile-gate on MikroTik RouterOS v7 (e.g. RB5009 / arm64)
# Documentation: docs/deploy-mikrotik.md; purpose and defaults of each environment variable: see docs/configuration.md
# Usage: edit the variables below -> upload to the router -> /import mikrotik-gate.rsc
# The comment or name of every added item contains "gate", so it is easy to find/remove later (the script is identified by its name gate-blocklist)
{
:local nasIP   "192.168.88.10"      ;# LAN IP of the NAS
:local domain  "nas.example.com"    ;# your domain; the certificate on DSM 5001 must be for this domain
:local disk    "usb1"               ;# see /disk print for the external disk name
:local image   "ghcr.io/sinnoken/turnstile-gate:latest"   ;# the router pulls the image directly from GHCR
:local siteKey "0x4AAAA_SITEKEY"
:local secret  "0x4AAAA_SECRET"
:local gateKey ""                   ;# empty = generated on import; to set your own, use the output of openssl rand -hex 32

# Cookie signing key: if empty (or still the placeholder from the old template), generate 64 hex characters with :rndstr; never use a public fixed value
:if (($gateKey = "") || ($gateKey = "REPLACE_WITH_openssl_rand_hex_32")) do={
    :set gateKey [:rndstr length=64 from="0123456789abcdef"]
    :put "GATE_KEY generated automatically (will be stored in /container/envs list=gate)"
}

# The forward/input rules below are inserted above the existing rules; if the IPv6 firewall is empty (default firewall not applied), stop here without changing anything
:if (([:len [/ipv6/firewall/filter/find chain=forward dynamic=no]] = 0) || \
     ([:len [/ipv6/firewall/filter/find chain=input dynamic=no]] = 0)) do={
    :error "The IPv6 firewall has no forward/input rules: apply the default firewall first (see IPv6 in docs/deploy-mikrotik.md), then import"
}

# ---------- 1. Container network ----------
/interface/bridge/add name=br-ct comment="gate"
/ip/address/add address=172.17.0.1/24 interface=br-ct comment="gate"
# IPv6 mirrors IPv4: the container uses ULA fd17::/64, WAN traffic comes in through dst-nat, outbound traffic leaves through masquerade (NAT66)
# advertise=no: do not send RAs on br-ct, so the container only has the fixed fd17::2 and the rules below can match it
/ipv6/address/add address=fd17::1/64 interface=br-ct advertise=no comment="gate"
/interface/veth/add name=veth-gate address=172.17.0.2/24,fd17::2/64 gateway=172.17.0.1 \
    gateway6=fd17::1 comment="gate"
/interface/bridge/port/add bridge=br-ct interface=veth-gate comment="gate"
# Note: do not add br-ct to the LAN interface list

# ---------- 2. Inbound: WAN 443 -> gate 8443 ----------
/ip/firewall/nat/add chain=dstnat in-interface-list=WAN protocol=tcp dst-port=443 \
    action=dst-nat to-addresses=172.17.0.2 to-ports=8443 comment="gate: WAN443->gate"
# IPv6: only forward traffic to the router's own address (the domain's AAAA); do not intercept 443 to other LAN hosts
/ipv6/firewall/nat/add chain=dstnat in-interface-list=WAN dst-address-type=local \
    protocol=tcp dst-port=443 action=dst-nat to-address=fd17::2 to-ports=8443 \
    comment="gate: WAN443->gate"
/ipv6/firewall/nat/add chain=srcnat src-address=fd17::/64 out-interface-list=WAN \
    action=masquerade comment="gate: container masquerade"

# ---------- 3. forward: rate limiting + container isolation (inserted at the top, in this order) ----------
:local fTop [:pick [/ip/firewall/filter/find chain=forward dynamic=no] 0]
/ip/firewall/filter/add place-before=$fTop chain=forward action=drop \
    dst-address=172.17.0.2 protocol=tcp dst-port=8443 connection-state=new \
    connection-limit=20,32 comment="gate: per-IP max 20 conns"
/ip/firewall/filter/add place-before=$fTop chain=forward action=accept \
    dst-address=172.17.0.2 protocol=tcp dst-port=8443 connection-state=new \
    dst-limit=30/1m,60,src-address/10m comment="gate: per-IP 30 new conn/min"
/ip/firewall/filter/add place-before=$fTop chain=forward action=drop \
    dst-address=172.17.0.2 protocol=tcp dst-port=8443 connection-state=new \
    comment="gate: over rate limit"
/ip/firewall/filter/add place-before=$fTop chain=forward action=accept \
    src-address=172.17.0.2 dst-address=$nasIP protocol=tcp dst-port=5001 \
    comment="gate: container -> DSM 5001"
/ip/firewall/filter/add place-before=$fTop chain=forward action=accept \
    src-address=172.17.0.2 out-interface-list=WAN protocol=tcp dst-port=443 \
    comment="gate: container -> internet 443 (siteverify)"
/ip/firewall/filter/add place-before=$fTop chain=forward action=drop \
    src-address=172.17.0.0/24 connection-state=new \
    comment="gate: container isolation"
# Blocklist port 9090 is only for the router itself to pull (router-originated traffic is output, not forward); drop all other LAN hosts
/ip/firewall/filter/add place-before=$fTop chain=forward action=drop \
    dst-address=172.17.0.2 protocol=tcp dst-port=9090 \
    comment="gate: blocklist router only"

# IPv6: treat one /64 as one source (the gate's block key is also /64); dst-limit has no prefix length, so it still counts per address
:local f6Top [:pick [/ipv6/firewall/filter/find chain=forward dynamic=no] 0]
/ipv6/firewall/filter/add place-before=$f6Top chain=forward action=drop \
    dst-address=fd17::2 protocol=tcp dst-port=8443 connection-state=new \
    connection-limit=20,64 comment="gate: per-/64 max 20 conns"
/ipv6/firewall/filter/add place-before=$f6Top chain=forward action=accept \
    dst-address=fd17::2 protocol=tcp dst-port=8443 connection-state=new \
    dst-limit=30/1m,60,src-address/10m comment="gate: per-IP 30 new conn/min"
/ipv6/firewall/filter/add place-before=$f6Top chain=forward action=drop \
    dst-address=fd17::2 protocol=tcp dst-port=8443 connection-state=new \
    comment="gate: over rate limit"
/ipv6/firewall/filter/add place-before=$f6Top chain=forward action=accept \
    src-address=fd17::2 out-interface-list=WAN protocol=tcp dst-port=443 \
    comment="gate: container -> internet 443 (siteverify)"
/ipv6/firewall/filter/add place-before=$f6Top chain=forward action=drop \
    src-address=fd17::/64 connection-state=new \
    comment="gate: container isolation"

# ---------- 4. input: the container may only use the router's DNS; drop everything else ----------
:local iTop [:pick [/ip/firewall/filter/find chain=input dynamic=no] 0]
/ip/firewall/filter/add place-before=$iTop chain=input action=accept \
    src-address=172.17.0.2 protocol=udp dst-port=53 comment="gate: DNS udp"
/ip/firewall/filter/add place-before=$iTop chain=input action=accept \
    src-address=172.17.0.2 protocol=tcp dst-port=53 comment="gate: DNS tcp"
# When the router pulls the blocklist, the container's replies go through input; this must come before the drop rule below
/ip/firewall/filter/add place-before=$iTop chain=input action=accept \
    src-address=172.17.0.2 protocol=tcp src-port=9090 \
    connection-state=established,related comment="gate: blocklist replies"
/ip/firewall/filter/add place-before=$iTop chain=input action=drop \
    src-address=172.17.0.0/24 comment="gate: no router access"
# Container DNS uses IPv4 (dns=172.17.0.1), so IPv6 needs no input accept rules
:local i6Top [:pick [/ipv6/firewall/filter/find chain=input dynamic=no] 0]
/ipv6/firewall/filter/add place-before=$i6Top chain=input action=drop \
    src-address=fd17::/64 comment="gate: no router access"

# ---------- 5. Account for DSM to push certificates (login only from the NAS) ----------
/user/group/add name=cert-push policy=ssh,ftp,read comment="gate"
/user/add name=gatecert group=cert-push address="$nasIP/32" \
    password=[:rndstr length=40 from="abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"] \
    comment="gate: DSM cert push (key login only)"

# ---------- 6. Container ----------
/container/config/set memory-high=128M tmpdir="$disk/tmp"
/container/envs/add list=gate key=TURNSTILE_SITEKEY value=$siteKey
/container/envs/add list=gate key=TURNSTILE_SECRET  value=$secret
/container/envs/add list=gate key=GATE_KEY          value=$gateKey
/container/envs/add list=gate key=UPSTREAM          value="https://$nasIP:5001"
/container/envs/add list=gate key=UPSTREAM_SERVER_NAME value=$domain
/container/envs/add list=gate key=ALLOWED_HOSTS     value=$domain
/container/envs/add list=gate key=BLOCKLIST_LISTEN  value="172.17.0.2:9090"
# Set explicitly: a missing certificate then stops the container with "load cert" instead of silently serving plain HTTP
/container/envs/add list=gate key=CERT_FILE         value="/cert/fullchain.pem"
/container/envs/add list=gate key=KEY_FILE          value="/cert/privkey.pem"
# Other variables (GOMEMLIMIT, SESSION_HOURS, etc.) use their defaults; see docs/configuration.md
/container/mounts/add list=gate-cert src="$disk/gate/cert" dst=/cert mode=ro
/container/add remote-image=$image check-certificate=yes interface=veth-gate envlists=gate \
    mountlists=gate-cert root-dir="$disk/gate/root" dns=172.17.0.1 \
    logging=yes start-on-boot=yes comment="gate"

# ---------- 7. Blocklist: pull the gate's /blocklist.json every minute into the address-list gate-block with timeouts ----------
# source={ } is a code block: $ variables are not expanded on import, so no escaping is needed; all variables used in the block are declared in it
# If the pull or parsing fails, only one warning line is logged; existing entries expire by their timeout, and it retries the next minute
/system/script/add name=gate-blocklist source={
    :onerror e in={
        :local r [/tool/fetch url="http://172.17.0.2:9090/blocklist.json" output=user as-value]
        :local j [:deserialize from=json value=($r->"data")]
        :foreach it in=($j->"items") do={
            :local ip ($it->"ip")
            :local t [:totime (($it->"ttl") . "s")]
            :local c ("gate: " . ($it->"event") . " #" . ($it->"strike"))
            :if ([:tostr $ip] ~ ":") do={
                :local id [/ipv6/firewall/address-list/find list=gate-block address=$ip]
                :if ([:len $id] = 0) do={
                    /ipv6/firewall/address-list/add list=gate-block address=$ip timeout=$t comment=$c
                } else={
                    /ipv6/firewall/address-list/set $id timeout=$t comment=$c
                }
            } else={
                :local id [/ip/firewall/address-list/find list=gate-block address=$ip]
                :if ([:len $id] = 0) do={
                    /ip/firewall/address-list/add list=gate-block address=$ip timeout=$t comment=$c
                } else={
                    /ip/firewall/address-list/set $id timeout=$t comment=$c
                }
            }
        }
    } do={ :log warning "gate-blocklist: $e" }
}
/system/scheduler/add name=gate-blocklist interval=1m on-event=gate-blocklist comment="gate"
# Only 443: a blocked address can still reach the VPN, and replies to connections from the LAN still come in
/ip/firewall/raw/add chain=prerouting in-interface-list=WAN src-address-list=gate-block \
    protocol=tcp dst-port=443 action=drop comment="gate: blocklist"
/ipv6/firewall/raw/add chain=prerouting in-interface-list=WAN src-address-list=gate-block \
    protocol=tcp dst-port=443 action=drop comment="gate: blocklist"

:put "OK. After /container/print shows stopped (download and extraction finished) and the certificate has been pushed, run:"
:put "/container/start [find comment=\"gate\"]"
}
