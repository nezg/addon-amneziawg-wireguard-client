#!/command/with-contenv bash
set -eu
umask 077

dir=/etc/amnezia/amneziawg
mkdir -p "$dir"
tmp=$(mktemp "$dir/.wg0.conf.XXXXXX")
trap 'rm -f "$tmp"' EXIT
if ! jq -er -f /usr/share/amneziawg-client/config.jq /data/options.json > "$tmp" 2>/dev/null; then
    echo 'Could not generate wg0 configuration. Check the client options and MTU (1280–1420).' >&2
    exit 1
fi
mv -f "$tmp" "$dir/wg0.conf"
echo 'Created wg0 configuration. PrivateKey, PublicKey, PresharedKey and HeaderProtectionKey: [redacted].'
