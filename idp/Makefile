.PHONY: backend-build backend-deploy infra-validate infra-plan infra-apply

FUNCTION := function
INFRA    := infrastructure

# Compile the Lambda binary (no packaging, no deploy).
backend-build:
	$(MAKE) -C $(FUNCTION) build

# Full deploy: package the zip (delegates to the function Makefile), then apply the infra.
backend-deploy:
	$(MAKE) -C $(FUNCTION) package
	$(MAKE) infra-apply

# Check the configuration without credentials. It depends on the build because the configuration
# hashes the binaries. The separate data folder keeps the check away from the S3 backend, which
# needs credentials, and leaves the folder that plan and apply work from untouched.
infra-validate: backend-build
	TF_DATA_DIR=.terraform/validate terraform -chdir=$(INFRA) init -backend=false -input=false
	TF_DATA_DIR=.terraform/validate terraform -chdir=$(INFRA) validate

infra-plan:
	terraform -chdir=$(INFRA) plan

infra-apply:
	terraform -chdir=$(INFRA) apply -auto-approve
