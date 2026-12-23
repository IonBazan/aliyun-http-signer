#!/usr/bin/env bash
set -euo pipefail

# WASM layer of plugins/hmac-auth:2.0.2
digest=e4b6ffa28c277d5e20c70f7af5a7340b9efcff5908bce297415dffa556212524
registry=https://higress-registry.cn-hangzhou.cr.aliyuncs.com
file="$(dirname "$0")/hmac-auth.wasm"
curl=(curl -fsSL --retry 3 --connect-timeout 10 --max-time 60)

service=$(curl -sSI --retry 3 --connect-timeout 10 --max-time 60 "$registry/v2/" | sed -n 's/.*service="\([^"]*\)".*/\1/p')
token=$("${curl[@]}" "https://dockerauth.cn-hangzhou.aliyuncs.com/auth?service=$service&scope=repository:plugins/hmac-auth:pull" | php -r 'echo json_decode(stream_get_contents(STDIN))->token;')
"${curl[@]}" -H "Authorization: Bearer $token" -o "$file" "$registry/v2/plugins/hmac-auth/blobs/sha256:$digest"
echo "$digest  $file" | shasum -a 256 -c
