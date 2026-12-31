#
# CryptoLib Makefile
#

# The "LOCALTGTS" defines the top-level targets that are implemented in this makefile
# Any other target may also be given, in that case it will simply be passed through.
LOCALTGTS := all clean debug internal kmc wolf openssl ep minimal
OTHERTGTS := $(filter-out $(LOCALTGTS),$(MAKECMDGOALS))

# As this makefile does not build any real files, treat everything as a PHONY target
# This ensures that the rule gets executed even if a file by that name does exist
.PHONY: $(LOCALTGTS) $(OTHERTGTS)

#
# Commands
#
all:
	$(MAKE) docs
	$(MAKE) minimal
	$(MAKE) internal
	$(MAKE) ep
	$(MAKE) wolf
	$(MAKE) openssl
	$(MAKE) kmc

clean:
	rm -rf ./build
	rm -rf ./docs/wiki/_build

debug:
	./support/scripts/docker_debug.sh

docs: clean
	./support/scripts/documentation_build.sh

internal: clean
	./support/scripts/build_internal.sh

kmc: clean
	./support/scripts/build_kmc.sh

wolf: clean
	./support/scripts/build_wolf.sh

openssl: clean
	./support/scripts/build_openssl.sh

ep: clean
	./support/scripts/build_ep.sh

minimal: clean
	./support/scripts/build_minimal.sh

env:
	./support/scripts/update_env.sh
