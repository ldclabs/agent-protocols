PYTHON ?= $(if $(wildcard .venv/bin/python),$(CURDIR)/.venv/bin/python,python3)

.PHONY: lint fix check-consistency test test-mail-interop test-protocol-interop mail-vectors version

lint:
	@cargo fmt --all -- --check
	@cargo clippy --all-targets --all-features
	@$(PYTHON) scripts/check_consistency.py

fix:
	@cargo fmt
	@cargo clippy --fix --workspace --tests

check-consistency:
	@$(PYTHON) scripts/check_consistency.py

test:
	@$(PYTHON) scripts/check_consistency.py
	@cargo check -p agent-protocols --no-default-features
	@cargo check -p agent-protocols --no-default-features --features http-client
	@cargo check -p agent-protocols --no-default-features --features local-connector
	@cargo test --workspace --no-default-features
	@cargo test --workspace --all-features -- --nocapture
	@pnpm test
	@$(PYTHON) -m pytest python/agent-protocols/tests
	@$(PYTHON) tests/mail_interop.py
	@$(PYTHON) tests/protocol_interop.py

test-mail-interop:
	@$(PYTHON) tests/mail_interop.py

test-protocol-interop:
	@$(PYTHON) tests/protocol_interop.py

# Regenerate docs/protocols/agent-mail/1.0.vectors.json after a Mail wire change.
mail-vectors:
	@$(PYTHON) tests/gen_mail_vectors.py

# Set the SDK version in all three manifests and the landing page note: make version VERSION=X.Y.Z
version:
	@$(PYTHON) scripts/set_version.py $(VERSION)
