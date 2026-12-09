# Code and manifests generated from the API types. Never edit the generated files by
# hand; change api/ or the kubebuilder markers and run `make generate manifests`.

CONTROLLER_TOOLS_VERSION ?= v0.23.0
LOCALBIN ?= $(CURDIR)/bin
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen-$(CONTROLLER_TOOLS_VERSION)
CHART := charts/remote-tunnel

.PHONY: all
all: generate manifests

.PHONY: generate
generate: $(CONTROLLER_GEN) ## Generate DeepCopy methods for the API types.
	$(CONTROLLER_GEN) object paths="./api/..."

.PHONY: manifests
manifests: $(CONTROLLER_GEN) ## Generate the CRDs and the RBAC roles of the tunnel server and the operator.
	$(CONTROLLER_GEN) crd paths="./api/..." output:crd:artifacts:config=config/crd/bases
	$(CONTROLLER_GEN) rbac:roleName=tunnel-server paths="./internal/kubestore/..." output:rbac:artifacts:config=config/rbac
	$(CONTROLLER_GEN) rbac:roleName=tunnel-operator paths="./internal/controller/..." output:rbac:artifacts:config=config/rbac/operator
	# The Helm chart ships copies of the generated CRDs and RBAC rules.
	cp config/crd/bases/*.yaml $(CHART)/crds/
	cp config/rbac/role.yaml $(CHART)/files/server-role.yaml
	cp config/rbac/operator/role.yaml $(CHART)/files/operator-role.yaml

.PHONY: verify-manifests
verify-manifests: generate manifests ## Fail if generated files, or the chart's copies, are not up to date.
	git diff --exit-code -- api config $(CHART)
	diff -r config/crd/bases $(CHART)/crds
	test -z "$(shell git status --porcelain -- api config $(CHART))"

.PHONY: chart-lint
chart-lint: ## Lint and render the Helm chart with the values it is tested with.
	helm lint $(CHART) --set server.publicURL=https://tunnel.example.com
	helm template test $(CHART) --namespace remote-tunnel --set server.publicURL=https://tunnel.example.com > /dev/null
	for values in $(CHART)/ci/*-values.yaml; do \
		echo "render with $$values"; \
		helm template test $(CHART) --namespace remote-tunnel -f $$values > /dev/null || exit 1; \
	done

.PHONY: test
test: ## Run the tests.
	go test -race ./...

$(CONTROLLER_GEN):
	mkdir -p $(LOCALBIN)
	GOBIN=$(LOCALBIN) go install sigs.k8s.io/controller-tools/cmd/controller-gen@$(CONTROLLER_TOOLS_VERSION)
	mv $(LOCALBIN)/controller-gen $(CONTROLLER_GEN)
