BL_SECRET=docs-business-logic VEN_SECRET=docs-ven HMAC_SECRET=docs-webhook
program='{"programID":"prg-00000001","eventName":"docs","intervals":[{"id":0,"payloads":[{"type":"PRICE","values":[0.2]}]}],"intervalPeriod":{"start":"2026-02-11T12:00:00Z","duration":"PT1H"}}'
echo "$program" >event.json
echo "$program" >amended.json
# The page writes $SECRET for the secret of the client it talks as, and $BL and $VEN for tokens.
before() {
    case "$1" in
    *'$SECRET'*) SECRET=${OPENADR_CLIENT_SECRET:-$BL_SECRET} ;;
    esac
}
