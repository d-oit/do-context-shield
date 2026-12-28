#!/bin/sh
# Test fixture for the persistent worker protocol: reads NDJSON request lines
# from stdin in a loop and answers according to the mode in $1. Each request
# carries a "request_id" that the response must echo, and each request carries
# a "method" field. The first request is always the "hello" handshake.
mode="${1:-ok}"

# Read the hello handshake.
read -r hello || exit 1

case "$mode" in
  # Negotiation failures.
  hello-bad-json)
    printf '%s\n' 'not json'
    exit 0
    ;;
  hello-wrong-id)
    printf '%s\n' '{"request_id":99,"version":1,"capabilities":["detect","vault"]}'
    exit 0
    ;;
  hello-wrong-version)
    printf '%s\n' '{"request_id":0,"version":99,"capabilities":["detect","vault"]}'
    exit 0
    ;;
  hello-no-capability)
    printf '%s\n' '{"request_id":0,"version":1,"capabilities":["other"]}'
    exit 0
    ;;
  hello-missing-fields)
    printf '%s\n' '{"request_id":0}'
    exit 0
    ;;
esac

# Confirm the hello handshake for all other modes.
printf '%s\n' '{"request_id":0,"version":1,"capabilities":["detect","vault","judge","plan","transform"]}'

# Main request loop.
while read -r request; do
  # Extract request_id and method from the request line.
  request_id=$(printf '%s' "$request" | sed -n 's/.*"request_id":\([0-9]*\).*/\1/p')
  method=$(printf '%s' "$request" | sed -n 's/.*"method":"\([^"]*\)".*/\1/p')

  case "$mode" in
    # --- detector modes ---
    detect-ok)
      case "$method" in
        detect)
          printf '%s\n' "{\"request_id\":$request_id,\"entities\":[{\"kind\":\"email\",\"start\":0,\"end\":17,\"confidence\":0.99}]}"
          ;;
        close)
          printf '%s\n' "{\"request_id\":$request_id,\"closed\":true}"
          exit 0
          ;;
      esac
      ;;
    detect-clean)
      case "$method" in
        detect)
          printf '%s\n' "{\"request_id\":$request_id,\"entities\":[],\"text\":\"\"}"
          ;;
        close)
          printf '%s\n' "{\"request_id\":$request_id,\"closed\":true}"
          exit 0
          ;;
      esac
      ;;
    detect-count)
      # Statefulness proof: count requests in a file and return the count.
      count_file="${2:-/tmp/persistent-count}"
      count=0
      [ -f "$count_file" ] && count=$(cat "$count_file")
      count=$((count + 1))
      printf '%s' "$count" > "$count_file"
      case "$method" in
        detect)
          printf '%s\n' "{\"request_id\":$request_id,\"entities\":[],\"text\":\"call-$count\"}"
          ;;
        close)
          printf '%s\n' "{\"request_id\":$request_id,\"closed\":true}"
          rm -f "$count_file"
          exit 0
          ;;
      esac
      ;;
    # --- protocol violation modes ---
    wrong-id)
      case "$method" in
        detect)
          printf '%s\n' "{\"request_id\":999,\"entities\":[],\"text\":\"\"}"
          ;;
        close)
          printf '%s\n' "{\"request_id\":$request_id,\"closed\":true}"
          exit 0
          ;;
      esac
      ;;
    missing-id)
      case "$method" in
        detect)
          printf '%s\n' '{"entities":[],"text":""}'
          ;;
        close)
          printf '%s\n' "{\"request_id\":$request_id,\"closed\":true}"
          exit 0
          ;;
      esac
      ;;
    bad-json)
      case "$method" in
        detect)
          printf '%s\n' 'not json at all'
          ;;
        close)
          printf '%s\n' "{\"request_id\":$request_id,\"closed\":true}"
          exit 0
          ;;
      esac
      ;;
    eof-after-hello)
      # Exit immediately after the hello response: the next read hits EOF.
      exit 0
      ;;
    hang-after-hello)
      # Never respond to subsequent requests.
      sleep 30
      ;;
    close-refused)
      case "$method" in
        detect)
          printf '%s\n' "{\"request_id\":$request_id,\"entities\":[],\"text\":\"\"}"
          ;;
        close)
          printf '%s\n' "{\"request_id\":$request_id,\"closed\":false}"
          exit 0
          ;;
      esac
      ;;
    # --- vault modes ---
    vault-stateful)
      # A stateful vault: mappings persist in a file across requests within
      # the worker's lifetime. Uses a simple file-backed store keyed by scope.
      store_file="${2:-/tmp/persistent-vault-store}"
      case "$method" in
        vault_get_or_insert)
          scope=$(printf '%s' "$request" | sed -n 's/.*"scope":"\([^"]*\)".*/\1/p')
          kind=$(printf '%s' "$request" | sed -n 's/.*"kind":"\([^"]*\)".*/\1/p')
          original=$(printf '%s' "$request" | sed -n 's/.*"original":"\([^"]*\)".*/\1/p')
          key="${scope}:${kind}:${original}"
          token=""
          if [ -f "$store_file" ]; then
            token=$(sed -n "s|^${key}=||p" "$store_file" | head -1)
          fi
          if [ -z "$token" ]; then
            token="__DO_PRIVATE_$(printf '%s' "$kind" | tr 'a-z' 'A-Z')_1_0123456789abcdef__"
            printf '%s\n' "${key}=${token}" >> "$store_file"
            printf '%s\n' "${token}=${key}" >> "$store_file"
          fi
          printf '%s\n' "{\"request_id\":$request_id,\"token\":\"${token}\"}"
          ;;
        vault_resolve)
          scope=$(printf '%s' "$request" | sed -n 's/.*"scope":"\([^"]*\)".*/\1/p')
          token=$(printf '%s' "$request" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
          key=""
          if [ -f "$store_file" ]; then
            key=$(sed -n "s|^${token}=||p" "$store_file" | head -1)
          fi
          case "$key" in
            "${scope}:"*)
              rest="${key#${scope}:}"
              kind="${rest%%:*}"
              original="${rest#*:}"
              printf '%s\n' "{\"request_id\":$request_id,\"mapping\":{\"kind\":\"${kind}\",\"original\":\"${original}\",\"token\":\"${token}\"}}"
              ;;
            *)
              printf '%s\n' "{\"request_id\":$request_id,\"mapping\":null}"
              ;;
          esac
          ;;
        vault_delete_scope)
          scope=$(printf '%s' "$request" | sed -n 's/.*"scope":"\([^"]*\)".*/\1/p')
          if [ -f "$store_file" ]; then
            # Remove both directions: "scope:kind:original=token" lines and
            # "token=scope:kind:original" lines for this scope.
            grep -v "^${scope}:" "$store_file" | grep -v "=${scope}:" > "$store_file.tmp" 2>/dev/null || true
            mv "$store_file.tmp" "$store_file" 2>/dev/null || true
          fi
          printf '%s\n' "{\"request_id\":$request_id,\"deleted\":true}"
          ;;
        close)
          printf '%s\n' "{\"request_id\":$request_id,\"closed\":true}"
          rm -f "$store_file"
          exit 0
          ;;
      esac
      ;;
    *)
      # Default: echo back an empty entities response for any method.
      case "$method" in
        close)
          printf '%s\n' "{\"request_id\":$request_id,\"closed\":true}"
          exit 0
          ;;
        *)
          printf '%s\n' "{\"request_id\":$request_id,\"entities\":[],\"text\":\"\"}"
          ;;
      esac
      ;;
  esac
done
