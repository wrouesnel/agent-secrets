#!/bin/sh
# An agent-secrets exec backend over pass (passwordstore.org) that stores as
# well as reads. Values live in pass. Each item's attributes live in a plain
# JSON file beside the store, so listing never decrypts anything. Only items
# stored through agent-secrets are listed; use a discovery rule over another
# backend entry for entries you added to pass by hand.
#
#   backends:
#     pass:
#       kind: exec
#       commands:
#         get:    [/path/to/pass-backend.sh]
#         list:   [/path/to/pass-backend.sh]
#         store:  [/path/to/pass-backend.sh]
#         delete: [/path/to/pass-backend.sh]
#       list_format: json
#   store:
#     backend: pass
set -eu
store=${PASSWORD_STORE_DIR:-$HOME/.password-store}
meta=$store/.agent-secrets-meta
key=$AGENT_SECRETS_KEY
case $AGENT_SECRETS_OP in
get)
	# The whole entry: values stored here may span lines.
	pass show "$key"
	;;
store)
	# The value arrives on stdin and goes straight to pass.
	pass insert --multiline --force "$key" >/dev/null
	mkdir -p "$(dirname "$meta/$key")"
	# AGENT_SECRETS_REF is the attributes as a JSON object; record the key
	# with them so get and delete find the same entry.
	k=$(printf %s "$key" | sed 's/[\\"]/\\&/g')
	rest=${AGENT_SECRETS_REF#\{}
	case $rest in
	\}) printf '{"attributes":{"key":"%s"}}\n' "$k" ;;
	*) printf '{"attributes":{"key":"%s",%s}\n' "$k" "$rest" ;;
	esac >"$meta/$key.json"
	;;
delete)
	pass rm --force "$key" >/dev/null
	rm -f "$meta/$key.json"
	;;
list)
	if [ -d "$meta" ]; then
		find "$meta" -name '*.json' -exec cat {} +
	fi
	;;
*)
	echo "unknown operation $AGENT_SECRETS_OP" >&2
	exit 2
	;;
esac
