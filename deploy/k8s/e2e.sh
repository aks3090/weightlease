#!/usr/bin/env bash
# Deploys to the current kind cluster and checks the full lifecycle:
# no policy -> denied, policy -> decrypts, revoked -> denied, and still denied
# after both pods are replaced. Needs docker, kind, kubectl and go.
set -euo pipefail
cd "$(dirname "$0")/../.."

work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT
wl="$work/weightlease"
d="$work/deployment"
platform=weightlease-platform customer=weightlease-customer guest=weightlease-guest

go build -o "$wl" ./cmd/weightlease
docker build -q -t weightlease:dev .
kind load docker-image weightlease:dev --name "${KIND_CLUSTER:-kind}"
"$wl" init -dir "$d" -broker-url "http://broker.$platform"

for ns in $platform $customer $guest; do
  kubectl create namespace $ns --dry-run=client -o yaml | kubectl apply -f -
done
kubectl label namespace $guest pod-security.kubernetes.io/enforce=restricted --overwrite
kubectl -n $platform create secret generic broker --from-file="$d/broker"
kubectl -n $customer create secret generic custodian --from-file="$d/custodian"
kubectl -n $guest create secret generic guest --from-file="$d/guest"
kubectl apply -f deploy/k8s/platform.yaml -f deploy/k8s/customer.yaml

ready() {
  kubectl -n $platform rollout status statefulset/broker --timeout=120s
  kubectl -n $customer rollout status statefulset/custodian --timeout=120s
}

# run_guest <released|check name>
run_guest() {
  local want=$1 job logs
  job=$(kubectl create -f deploy/k8s/guest-job.yaml -o name)
  for _ in $(seq 60); do
    [ -n "$(kubectl -n $guest get "$job" -o jsonpath='{.status.conditions[?(@.status=="True")].type}')" ] && break
    sleep 1
  done
  logs=$(kubectl -n $guest logs "$job")
  echo "$logs"
  if [ "$want" = released ]; then
    grep -q "model decrypted and verified" <<<"$logs"
  else
    grep -q "denied by $want" <<<"$logs"
  fi
  echo "PASS: $want"
}

forward() {
  kubectl -n $platform port-forward svc/broker 18081:80 >/dev/null &
  kubectl -n $customer port-forward svc/custodian 18082:80 >/dev/null &
  for port in 18081 18082; do
    curl -fsS --retry 20 --retry-delay 1 --retry-all-errors "http://127.0.0.1:$port/healthz" >/dev/null
  done
}
urls=http://127.0.0.1:18082,http://127.0.0.1:18081

ready
run_guest no_policy
forward
"$wl" publish -to "$urls" "$d"/statements/*.json
run_guest released
"$wl" revoke -to "$urls" -key "$d/owner/owner.key" -kind model -value demo-model -reason "e2e test"
run_guest revoked
kubectl -n $platform delete pod broker-0
kubectl -n $customer delete pod custodian-0
ready
run_guest revoked
echo "ALL PASS"
