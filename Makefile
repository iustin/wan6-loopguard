PREFIX      ?= /usr/local
DESTDIR     ?=
CARGO       ?= cargo
CARGO_FLAGS ?= --locked
NORUSTFMT   ?=
BINARY      := target/release/wan6-loopguard
MANPAGE     := man/wan6-loopguard.8
COMPLETION  := completions/wan6-loopguard.bash

.PHONY: all build release test check check-man check-shell test-netns install clean

all: build

build:
	$(CARGO) build $(CARGO_FLAGS)

release:
	$(CARGO) build --release $(CARGO_FLAGS)

test:
	$(CARGO) test $(CARGO_FLAGS)

check: check-man check-shell
ifeq ($(filter 1 true yes,$(NORUSTFMT)),)
	$(CARGO) fmt --all -- --check
endif
	$(CARGO) clippy --all-targets $(CARGO_FLAGS) -- -D warnings
	$(CARGO) test $(CARGO_FLAGS)

check-shell:
	bash -n $(COMPLETION)
	shellcheck $(COMPLETION) tests/completion_test.sh tests/netns_test.sh
	tests/completion_test.sh

check-man:
	lexgrog $(MANPAGE)
	@out=$$(groff -man -Tutf8 -ww -z $(MANPAGE) 2>&1); \
	if [ -n "$$out" ]; then printf '%s\n' "$$out" >&2; exit 1; fi
	@out=$$(MANWIDTH=80 man --warnings -l $(MANPAGE) 2>&1 >/dev/null); \
	if [ -n "$$out" ]; then printf '%s\n' "$$out" >&2; exit 1; fi

test-netns: release
	unshare -rn tests/netns_test.sh "$(CURDIR)/$(BINARY)"

install: release
	install -D -m 0755 $(BINARY) "$(DESTDIR)$(PREFIX)/sbin/wan6-loopguard"
	install -D -m 0644 $(MANPAGE) "$(DESTDIR)$(PREFIX)/share/man/man8/wan6-loopguard.8"
	install -D -m 0644 $(COMPLETION) "$(DESTDIR)$(PREFIX)/share/bash-completion/completions/wan6-loopguard"
	install -D -m 0644 iproute2/wan6-loopguard.conf "$(DESTDIR)/etc/iproute2/rt_protos.d/wan6-loopguard.conf"
	install -D -m 0644 systemd/wan6-loopguard@.service "$(DESTDIR)/etc/systemd/system/wan6-loopguard@.service"

clean:
	$(CARGO) clean
