# Emit only single-line values from the supported client settings.
def field($name; $value):
  if $value == null or $value == "" then empty
  elif ($value | tostring | explode | any(. < 32 or . == 127)) then error("Invalid value for " + $name)
  else "\($name) = \($value)" end;

.client
| (.mtu // 1280) as $mtu
| if ($mtu | type) != "number" or ($mtu | floor) != $mtu or $mtu < 1280 or $mtu > 1420
  then error("client.mtu must be an integer from 1280 to 1420") else . end
| "[Interface]",
  field("Address"; .address),
  field("MTU"; $mtu),
  (.dns[]? | field("DNS"; .)),
  field("PrivateKey"; .private_key),
  field("Jc"; .jc), field("Jmin"; .jmin), field("Jmax"; .jmax),
  field("S1"; .s1), field("S2"; .s2), field("S3"; .s3), field("S4"; .s4),
  field("H1"; .h1), field("H2"; .h2), field("H3"; .h3), field("H4"; .h4),
  field("I1"; .i1),
  field("HeaderProtectionKey"; .header_protection_key),
  field("RekeyAfterTime"; .rekey_after_time),
  field("RekeyTimeout"; .rekey_timeout),
  field("RejectAfterTime"; .reject_after_time),
  field("KeepaliveTimeout"; .keepalive_timeout),
  field("MaxHandshakeAttempts"; .max_handshake_attempts),
  (if .random_trailers then "RandomTrailers = on" else empty end),
  (if .disable_cookies then "DisableCookies = on" else empty end),
  "", "[Peer]",
  field("PublicKey"; .peer.public_key),
  field("PresharedKey"; .peer.preshared_key),
  field("AllowedIPs"; (.peer.allowed_ips | join(", "))),
  field("Endpoint"; .peer.endpoint),
  field("PersistentKeepalive"; .peer.persistent_keepalive)
