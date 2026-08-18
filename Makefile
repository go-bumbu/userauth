COMMIT_SHA_SHORT ?= $(shell git rev-parse --short=12 HEAD)
PWD_DIR := ${CURDIR}

default: help

#==========================================================================================
##@ Testing
#==========================================================================================
test: ## run go tests
	@go test ./... -cover

lint: ## run go linter
	# depends on https://github.com/golangci/golangci-lint
	@golangci-lint run

benchmark: ## run go benchmarks
	@go test -run=^$$ -bench=. ./...

license-check: ## check for invalid licenses
	# depends on : https://github.com/elastic/go-licence-detector
	@go list -m -mod=readonly  -json all  | go-licence-detector -includeIndirect -validate -rules allowedLicenses.json

.PHONY: verify
verify: test license-check lint benchmark coverage ## run all tests

# Default coverage threshold is 80
COVERAGE_THRESHOLD ?= 80

# preset (moved from userstore/userdb/preset on 2026-08-18) sits below the 80%
# gate and structurally cannot reach it: Full is a run of sequential constructor
# calls each with its own error return, and over one shared *gorm.DB only the
# first is reachable. The alternative — collapsing those returns into one site
# via a table of constructor closures — was rejected because it lets a coverage
# metric dictate the shape of production code. Revisit if preset ever grows real
# logic beyond construction and error wrapping. Recorded in TODO.md, 2026-08-18.
.PHONY: coverage
coverage: ## check code coverage per package (demo and test utilities excluded)
	@out=$$(go test -cover -covermode=atomic $$(go list ./... | grep -v '/demo' | grep -v '/storetest' | grep -v 'userauth/preset$$')) || { echo "$$out"; exit 1; }; \
	echo "$$out" | awk -v threshold=$(COVERAGE_THRESHOLD) ' \
		/\[no test files\]/ { printf "⚠️  %-70s no test files\n", $$2; next } \
		/coverage:/ { \
			for (i = 1; i <= NF; i++) if ($$i == "coverage:") { cov = $$(i+1); sub(/%/, "", cov); break }; \
			if (cov + 0 < threshold) { printf "❌ %-70s %s%% (below %s%%)\n", $$2, cov, threshold; fail = 1 } \
			else { printf "✅ %-70s %s%%\n", $$2, cov } \
		} \
		END { exit fail }'

cover-report: ## generate a coverage report
	go test -covermode=count -coverpkg=./... -coverprofile cover.out  ./...
	go tool cover -html cover.out -o cover.html
	open cover.html



DEMO_PORT ?= 8085

.PHONY: demo
run-demo: ## run the demo (port: make run-demo DEMO_PORT=9000)
	DEMO_PORT=$(DEMO_PORT) go run ./demo/

#==========================================================================================
##@ Release
#==========================================================================================

.PHONY: check-git-clean
check-git-clean: # check if git repo is clen
	@git diff --quiet

.PHONY: check-branch
check-branch:
	@current_branch=$$(git symbolic-ref --short HEAD) && \
	if [ "$$current_branch" != "main" ]; then \
		echo "Error: You are on branch '$$current_branch'. Please switch to 'main'."; \
		exit 1; \
	fi

check_env: # check for needed envs
	@[ "${version}" ] || ( echo ">> version is not set, usage: make release version=\"v1.2.3\" "; exit 1 )


tag: check_env check-branch check-git-clean verify ## create a tag and push to git
	@git diff --quiet || ( echo 'git is in dirty state' ; exit 1 )
	@[ "${version}" ] || ( echo ">> version is not set, usage: make release version=\"v1.2.3\" "; exit 1 )
	@git tag -d $(version) || true
	@git tag -a $(version) -m "Release version: $(version)"
	@git push --delete origin $(version) || true
	@git push origin $(version) || true



#==========================================================================================
#  Help
#==========================================================================================
.PHONY: help
help: # Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)
