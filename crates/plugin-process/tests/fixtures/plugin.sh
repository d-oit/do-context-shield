#!/bin/sh
# Test fixture for the process plugin protocol: reads one NDJSON request line
# from stdin and answers according to the mode in $1. The shared error modes
# (`junk`, `empty`, `exit`, `hang`) apply to every capability.
mode="${1:-ok}"
read -r request || true
case "$mode" in
  # detector
  detect-ok)       printf '%s\n' '{"entities":[{"kind":"email","start":0,"end":17,"confidence":0.99}]}' ;;
  detect-two)      printf '%s\n' '{"entities":[{"kind":"phone","start":6,"end":17},{"kind":"email","start":0,"end":5}]}' ;;
  detect-overlap)  printf '%s\n' '{"entities":[{"kind":"person","start":0,"end":5},{"kind":"email","start":0,"end":17}]}' ;;
  detect-mismatch) printf '%s\n' '{"entities":[{"kind":"email","start":0,"end":17,"value":"bob@example.com"}]}' ;;
  detect-badspan)  printf '%s\n' '{"entities":[{"kind":"person","start":1,"end":3}]}' ;;
  detect-late-long) printf '%s\n' '{"entities":[{"kind":"person","start":0,"end":2},{"kind":"api_key","start":1,"end":12}]}' ;;
  detect-zero)     printf '%s\n' '{"entities":[]}' ;;
  # A secret-shaped span, for the policy/overlap threat cases.
  detect-secret)   printf '%s\n' '{"entities":[{"kind":"api_key","start":0,"end":12,"confidence":0.99}]}' ;;
  # Two aliases for overlapping spans: a shorter person label inside a wider
  # secret label. Longest-span-wins must keep the secret.
  detect-overlap-secret) printf '%s\n' '{"entities":[{"kind":"person","start":0,"end":5,"confidence":0.9},{"kind":"api_key","start":0,"end":12,"confidence":0.99}]}' ;;
  # Emit both lines in one printf call; separate calls can race with the
  # reader closing stdout after the first line.
  multiline)
    printf '%s\n%s\n' \
      '{"entities":[],"text":""}' \
      '{"entities":[{"kind":"email","start":0,"end":5}]}'
    # Stay alive so the driver's exit grace expires and it terminates the
    # child deterministically, instead of racing SIGPIPE on a closed pipe.
    sleep 30 ;;
  detect-clean)    printf '%s\n' '{"entities":[],"text":""}' ;;
  detect-argv)
    if [ "$#" -ne 5 ] ||
      [ "$2" != "with spaces" ] ||
      [ "$3" != "λ" ] ||
      [ "$4" != "" ] ||
      [ "$5" != "${EXPECTED_PROCESS_LITERAL_ARG:-}" ]; then
      exit 4
    fi
    printf '%s\n' '{"entities":[{"kind":"email","start":0,"end":17,"confidence":0.99}]}'
    ;;
  detect-exit-after-response)
    printf '%s\n' '{"entities":[],"text":""}'
    exit 3 ;;
  # policy
  plan-ok)      printf '%s\n' '{"plan":[{"index":0,"action":"pseudonymize"}]}' ;;
  plan-keep)    printf '%s\n' '{"plan":[{"index":0,"action":"keep"}]}' ;;
  plan-two)     printf '%s\n' '{"plan":[{"index":0,"action":"pseudonymize"},{"index":1,"action":"redact"}]}' ;;
  plan-missing) printf '%s\n' '{"plan":[{"index":0,"action":"keep"}]}' ;;
  plan-dupe)    printf '%s\n' '{"plan":[{"index":0,"action":"keep"},{"index":0,"action":"redact"}]}' ;;
  plan-range)   printf '%s\n' '{"plan":[{"index":0,"action":"keep"},{"index":7,"action":"keep"}]}' ;;
  plan-unknown) printf '%s\n' '{"plan":[{"index":0,"action":"nope"},{"index":1,"action":"keep"}]}' ;;
  plan-block)   printf '%s\n' '{"plan":[{"index":0,"action":"block"}]}' ;;
  plan-review)  printf '%s\n' '{"plan":[{"index":0,"action":"review"}]}' ;;
  plan-context)
    case "$request" in
      *'"recipient":"unknown"'*) printf '%s\n' '{"plan":[{"index":0,"action":"block"}]}' ;;
      *'"recipient":"local"'*)   printf '%s\n' '{"plan":[{"index":0,"action":"keep"}]}' ;;
      *'"purpose":"legal-hold"'*) printf '%s\n' '{"plan":[{"index":0,"action":"keep"}]}' ;;
      *'"jurisdiction":"DE"'*)   printf '%s\n' '{"plan":[{"index":0,"action":"keep"}]}' ;;
      *)                         printf '%s\n' '{"plan":[{"index":0,"action":"redact"}]}' ;;
    esac ;;
  plan-judged)
    case "$request" in
      *'"judgments":[{"index":0,"label":"business","confidence":0.95}]'*) printf '%s\n' '{"plan":[{"index":0,"action":"keep"}]}' ;;
      *) printf '%s\n' '{"plan":[{"index":0,"action":"redact"}]}' ;;
    esac ;;
  # judge
  judge-ok)            printf '%s\n' '{"judgments":[{"index":0,"label":"business","confidence":0.95}]}' ;;
  judge-abstain)       printf '%s\n' '{"judgments":[]}' ;;
  judge-range)         printf '%s\n' '{"judgments":[{"index":7,"label":"personal","confidence":0.9}]}' ;;
  judge-dupe)          printf '%s\n' '{"judgments":[{"index":0,"label":"personal","confidence":0.9},{"index":0,"label":"business","confidence":0.9}]}' ;;
  judge-confidence)    printf '%s\n' '{"judgments":[{"index":0,"label":"personal","confidence":1.5}]}' ;;
  judge-unknown-label) printf '%s\n' '{"judgments":[{"index":0,"label":"banana","confidence":0.9}]}' ;;
  # transformer
  transform-ok)       printf '%s\n' '{"text":"__DO_PRIVATE_EMAIL_1__","mappings":[{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_1__"}]}' ;;
  transform-compact)  printf '%s\n' '{"text":"__DO_PRIVATE_0123456789ABCDEF__","mappings":[{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_0123456789ABCDEF__"}]}' ;;
  transform-wrapped)  printf '%s\n' '{"text":"<<__DO_PRIVATE_EMAIL_1__>>","mappings":[{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_1__"}]}' ;;
  transform-redact)   printf '%s\n' '{"text":"__DO_PRIVATE_REDACTED__"}' ;;
  transform-leak)     printf '%s\n' '{"text":"alice@example.com __DO_PRIVATE_EMAIL_1__","mappings":[{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_1__"}]}' ;;
  transform-notoken)  printf '%s\n' '{"text":"(removed)","mappings":[{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_1__"}]}' ;;
  transform-unplanned) printf '%s\n' '{"text":"__DO_PRIVATE_PHONE_1__","mappings":[{"kind":"phone","original":"example.com","token":"__DO_PRIVATE_PHONE_1__"}]}' ;;
  transform-foreign)  printf '%s\n' '{"text":"__DO_PRIVATE_EMAIL_9__","mappings":[{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_9__"}]}' ;;
  transform-dropkeep) printf '%s\n' '{"text":"__DO_PRIVATE_REDACTED__"}' ;;
  transform-duplicate-token)   printf '%s\n' '{"text":"__DO_PRIVATE_EMAIL_1__ __DO_PRIVATE_EMAIL_1__","mappings":[{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_1__"},{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_1__"}]}' ;;
  transform-duplicate-mapping) printf '%s\n' '{"text":"__DO_PRIVATE_EMAIL_1__ __DO_PRIVATE_EMAIL_2__","mappings":[{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_1__"},{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_2__"}]}' ;;
  # vault: a hit requires scope s1 and the fixture's one known token
  vault-ok)
    case "$request" in
      *vault_get_or_insert*) printf '%s\n' '{"token":"__DO_PRIVATE_EMAIL_1__"}' ;;
      *vault_delete_scope*) printf '%s\n' '{"deleted":true}' ;;
      *'"scope":"s1"'*'"token":"__DO_PRIVATE_EMAIL_1__"'*) printf '%s\n' '{"mapping":{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_1__"}}' ;;
      *) printf '%s\n' '{"mapping":null}' ;;
    esac ;;
  vault-delete-refused) printf '%s\n' '{"deleted":false}' ;;
  vault-bad-token)   printf '%s\n' '{"token":"NOT_A_PLACEHOLDER"}' ;;
  vault-unresolvable)
    case "$request" in
      *vault_get_or_insert*) printf '%s\n' '{"token":"__DO_PRIVATE_EMAIL_1__"}' ;;
      *) printf '%s\n' '{"mapping":null}' ;;
    esac ;;
  vault-wrong-mapping)
    case "$request" in
      *vault_get_or_insert*) printf '%s\n' '{"token":"__DO_PRIVATE_EMAIL_1__"}' ;;
      *) printf '%s\n' '{"mapping":{"kind":"phone","original":"bob@example.com","token":"__DO_PRIVATE_EMAIL_1__"}}' ;;
    esac ;;
  vault-wrong-token) printf '%s\n' '{"mapping":{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_9__"}}' ;;
  vault-miss)        printf '%s\n' '{"mapping":null}' ;;
  # vault-compact: honors the optional "token_format":"compact" request field
  # with deterministic tokens (a fresh child starts per one-shot request).
  # Without the field it mints the legacy kind-tagged format, so both
  # directions of the version skew are exercisable.
  vault-compact)
    case "$request" in
      *vault_get_or_insert_many*)
        case "$request" in
          *'"token_format":"compact"'*) printf '%s\n' '{"results":[{"scope":"s1","kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_0123456789ABCDEF__"}]}' ;;
          *) printf '%s\n' '{"results":[{"scope":"s1","kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_1_0123456789ABCDEF__"}]}' ;;
        esac ;;
      *vault_get_or_insert*)
        case "$request" in
          *'"token_format":"compact"'*) printf '%s\n' '{"token":"__DO_PRIVATE_0123456789ABCDEF__"}' ;;
          *) printf '%s\n' '{"token":"__DO_PRIVATE_EMAIL_1_0123456789ABCDEF__"}' ;;
        esac ;;
      *vault_delete_scope*) printf '%s\n' '{"deleted":true}' ;;
      *'"token":"__DO_PRIVATE_0123456789ABCDEF__"'*) printf '%s\n' '{"mapping":{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_0123456789ABCDEF__"}}' ;;
      *'"token":"__DO_PRIVATE_EMAIL_1_0123456789ABCDEF__"'*) printf '%s\n' '{"mapping":{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_1_0123456789ABCDEF__"}}' ;;
      *) printf '%s\n' '{"mapping":null}' ;;
    esac ;;
  # shared
  # One byte past the documented 8 MiB response cap.
  oversized)
    dd if=/dev/zero bs=1048576 count=8 2>/dev/null
    dd if=/dev/zero bs=1 count=1 2>/dev/null ;;
  junk)  printf '%s\n' 'not json' ;;
  empty) : ;;
  exit)  exit 3 ;;
  hang)  sleep 30 ;;
  # First call fails, later calls in the same test succeed: a hostile request
  # must not poison the next invocation (each call starts a fresh child).
  counter)
    if [ -n "${2:-}" ] && [ -f "$2" ]; then
      printf '%s\n' '{"entities":[],"text":""}'
    else
      : "${2:?counter mode needs a marker file}"
      : > "$2"
      printf '%s\n' 'not json'
    fi ;;
  *)     printf '%s\n' '{"entities":[]}' ;;
esac
