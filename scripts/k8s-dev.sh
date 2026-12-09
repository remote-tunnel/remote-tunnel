#!/usr/bin/env bash
# Deploys the tunnel server, the operator, a development pod with the agent and a
# Workspace to the single-node kubeadm cluster in the lima VM "dev-cp", for manual
# end-to-end testing.
#
# Usage:
#   scripts/k8s-dev.sh up        build, copy binaries into the VM, deploy, port-forward
#   scripts/k8s-dev.sh status    show pods and recent logs
#   scripts/k8s-dev.sh down      delete the namespace, stop the port forward, remove binaries
#
# Environment:
#   LIMA_INSTANCE  lima instance name (default dev-cp)
#   LOCAL_PORT     local port of the server's port forward (default 18080)
#
# Generated secrets and logs live under .dev/k8s/ (git-ignored).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE="$ROOT/.dev/k8s"
INSTANCE="${LIMA_INSTANCE:-dev-cp}"
LOCAL_PORT="${LOCAL_PORT:-18080}"
NAMESPACE=vstunnel
REMOTE_BIN=/opt/vstunnel/bin
MANIFEST="$ROOT/deploy/k8s/dev-hostpath.yaml"
CRDS=(tunnels workspaces)
ROLES=("$ROOT/config/rbac/role.yaml" "$ROOT/config/rbac/operator/role.yaml")
WORKSPACE=k8s-dev-ws

mkdir -p "$STATE"
LOG="$STATE/k8s-dev.log"
exec > >(tee -a "$LOG") 2>&1

TOTAL=0
STEP=0
STEP_NAME=""
STEP_START=0
step() {
	STEP=$((STEP + 1))
	STEP_NAME="$1"
	STEP_START=$SECONDS
	echo "⏳ $STEP/$TOTAL › $STEP_NAME ..."
}
ok() {
	echo "✅ $STEP/$TOTAL › $STEP_NAME  $((SECONDS - STEP_START))s"
}
trap 'echo "❌ $STEP/$TOTAL › $STEP_NAME  failed, log: $LOG"' ERR

vm() {
	limactl shell "$INSTANCE" -- "$@"
}
kube() {
	vm sudo -n kubectl --kubeconfig /etc/kubernetes/admin.conf "$@"
}

stop_port_forward() {
	# The bracket keeps pkill from matching the shell that runs it.
	vm sh -c "sudo -n pkill -f '[p]ort-forward -n $NAMESPACE svc/tunnel-server' || true"
}

up() {
	TOTAL=7
	step "build linux/$(vm uname -m) binaries"
	local arch
	case "$(vm uname -m)" in
		aarch64) arch=arm64 ;;
		x86_64) arch=amd64 ;;
		*) echo "unsupported VM architecture" >&2; exit 1 ;;
	esac
	mkdir -p "$STATE/bin"
	for cmd in tunnel-server tunnel-agent tunnel-operator; do
		(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags='-s -w' -o "$STATE/bin/$cmd" "./cmd/$cmd")
	done
	ok

	step "generate secrets"
	if [[ ! -s "$STATE/user-token" ]]; then
		(umask 077
			openssl rand -hex 24 > "$STATE/user-token"
			openssl rand -base64 32 > "$STATE/signing-key"
			printf '{"users":[{"name":"dev","token":"%s"}]}\n' "$(cat "$STATE/user-token")" > "$STATE/users.json")
		echo "new secrets in $STATE"
	else
		echo "reusing secrets in $STATE"
	fi
	ok

	step "copy binaries into the VM ($INSTANCE:$REMOTE_BIN)"
	vm sudo -n mkdir -p "$REMOTE_BIN"
	for cmd in tunnel-server tunnel-agent tunnel-operator; do
		limactl copy "$STATE/bin/$cmd" "$INSTANCE:/tmp/$cmd"
		vm sudo -n install -m 0755 "/tmp/$cmd" "$REMOTE_BIN/$cmd"
		vm rm -f "/tmp/$cmd"
	done
	ok

	step "create namespace and secret"
	kube create namespace "$NAMESPACE" --dry-run=client -o yaml | kube apply -f -
	# The secrets travel as files, never on a command line where ps would show them.
	local remote_dir
	remote_dir="$(vm mktemp -d /tmp/vstunnel-secrets.XXXXXX)"
	for name in users.json signing-key; do
		limactl copy "$STATE/$name" "$INSTANCE:$remote_dir/$name"
	done
	vm chmod 600 "$remote_dir/users.json" "$remote_dir/signing-key"
	vm sudo -n kubectl --kubeconfig /etc/kubernetes/admin.conf -n "$NAMESPACE" create secret generic vstunnel-secrets \
		--from-file=users.json="$remote_dir/users.json" \
		--from-file=signing-key="$remote_dir/signing-key" \
		--dry-run=client -o yaml | kube apply -f -
	vm rm -rf "$remote_dir"
	ok

	step "apply the CRDs, the roles and $MANIFEST"
	for crd in "${CRDS[@]}"; do
		kube apply -f - < "$ROOT/config/crd/bases/remote-tunnel.github.io_$crd.yaml"
		kube wait --for=condition=Established "crd/$crd.remote-tunnel.github.io" --timeout=60s
	done
	for role in "${ROLES[@]}"; do
		kube apply -f - < "$role"
	done
	# dev-pod used to be a bare Pod; it would serve the tunnel next to the Deployment's.
	if [[ -z "$(kube -n "$NAMESPACE" get pod dev-pod --ignore-not-found -o jsonpath='{.metadata.ownerReferences}')" ]]; then
		kube -n "$NAMESPACE" delete pod dev-pod --ignore-not-found --wait=true
	fi
	kube apply -f - < "$MANIFEST"
	# Pick up new binaries on a re-run.
	kube -n "$NAMESPACE" rollout restart deployment/tunnel-server deployment/tunnel-operator deployment/dev-pod
	ok

	step "wait for the server, the operator, the dev pod and workspace $WORKSPACE"
	kube -n "$NAMESPACE" rollout status deployment/tunnel-server --timeout=180s
	kube -n "$NAMESPACE" rollout status deployment/tunnel-operator --timeout=180s
	kube -n "$NAMESPACE" rollout status deployment/dev-pod --timeout=180s
	# The first start pulls the workspace image.
	kube -n "$NAMESPACE" wait --for=condition=Ready "workspace/$WORKSPACE" --timeout=600s
	ok

	step "port-forward 127.0.0.1:$LOCAL_PORT to the server"
	stop_port_forward
	# Lima forwards ports the VM listens on to the same port on this machine. setsid keeps
	# the forward alive after the shell session that started it ends.
	vm sh -c "setsid nohup sudo -n kubectl --kubeconfig /etc/kubernetes/admin.conf port-forward -n $NAMESPACE svc/tunnel-server $LOCAL_PORT:8080 --address 127.0.0.1 > /tmp/vstunnel-port-forward.log 2>&1 < /dev/null &"
	for _ in $(seq 1 30); do
		curl -sf "http://127.0.0.1:$LOCAL_PORT/healthz" >/dev/null && break
		sleep 1
	done
	curl -sf "http://127.0.0.1:$LOCAL_PORT/healthz" >/dev/null
	echo "server reachable at http://127.0.0.1:$LOCAL_PORT"
	ok
	echo "user token: $STATE/user-token   log: $LOG"
}

status() {
	kube -n "$NAMESPACE" get pods -o wide
	kube -n "$NAMESPACE" get workspaces,tunnels
	echo "--- server log"
	kube -n "$NAMESPACE" logs deployment/tunnel-server --tail=20
	echo "--- operator log"
	kube -n "$NAMESPACE" logs deployment/tunnel-operator --tail=20
	echo "--- dev-pod log"
	kube -n "$NAMESPACE" logs deployment/dev-pod --tail=30
}

down() {
	TOTAL=3
	step "stop the port forward"
	stop_port_forward
	ok
	step "delete namespace $NAMESPACE and the cluster-wide objects"
	kube delete namespace "$NAMESPACE" --ignore-not-found --wait=true --timeout=180s
	kube delete clusterrolebinding vstunnel-tunnel-server-auth-delegator --ignore-not-found
	kube delete clusterrole tunnel-server tunnel-operator --ignore-not-found
	for crd in "${CRDS[@]}"; do
		kube delete crd "$crd.remote-tunnel.github.io" --ignore-not-found
	done
	ok
	step "remove $REMOTE_BIN and the port forward log from the VM"
	vm sudo -n rm -rf /opt/vstunnel /tmp/vstunnel-port-forward.log
	ok
}

case "${1:-}" in
	up) up ;;
	status) status ;;
	down) down ;;
	*) sed -n '2,14p' "${BASH_SOURCE[0]}"; exit 2 ;;
esac
