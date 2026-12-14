PREFIX  ?= /usr/local
DESTDIR ?=
CARGO   ?= cargo
BINARY  := target/release/wan6-loopguard

.PHONY: all build release test check test-netns install clean

all: build

build:
	$(CARGO) build --locked

release:
	$(CARGO) build --release --locked

test:
	$(CARGO) test --locked

check:
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --all-targets --locked -- -D warnings
	$(CARGO) test --locked

test-netns: release
	unshare -rn tests/netns_test.sh "$(CURDIR)/$(BINARY)"

install: release
	install -D -m 0755 $(BINARY) "$(DESTDIR)$(PREFIX)/sbin/wan6-loopguard"
	install -D -m 0644 iproute2/wan6-loopguard.conf "$(DESTDIR)/etc/iproute2/rt_protos.d/wan6-loopguard.conf"
	install -D -m 0644 systemd/wan6-loopguard@.service "$(DESTDIR)/etc/systemd/system/wan6-loopguard@.service"

clean:
	$(CARGO) clean
