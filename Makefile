.DEFAULT_GOAL := help

lint: ## Run TypeScript type checking
	npx tsc --noEmit

update: ## Update all dependencies to latest versions
	npx npm-check-updates -u
	npm install

test: ## Run test suite
	npx vitest run

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'
