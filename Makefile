ifeq ($(PUPPET_PATH),)
PUPPET_PATH := ../puppet/
else
PUPPET_PATH := $(PUPPET_PATH)/
endif

all:

check:
	@[ -n '$(LOCAL_KEYSERVER)' ] || [ -n '${AUTOSIGN_NO_SEND_KEYS}' ] || { \
		echo "Please set LOCAL_KEYSERVER to local keyserver address for pushing,"; \
		echo "or AUTOSIGN_NO_SEND_KEYS=1 to disable pushing."; \
		exit 1; \
	}
	+$(MAKE) clean
	umask 077 && mkdir -p gnupghome
	[ -n '${AUTOSIGN_NO_SEND_KEYS}' ] || echo 'keyserver $(LOCAL_KEYSERVER)' > gnupghome/gpg.conf
	@echo Generating authority key ...
	GNUPGHOME=$${PWD}/gnupghome gpg --batch --passphrase '' --quick-gen-key 'Testing Authority Key'
	@echo Performing the initial run ...
	GNUPGHOME=$${PWD}/gnupghome bash ./autosign.bash
	@echo Performing the verification run ...
	GNUPGHOME=$${PWD}/gnupghome bash ./autosign.bash

# This is a helper for infra
update-puppet:
	OLD_COMMIT=$$(grep scriptrev $(PUPPET_PATH)/dist/openpgp_auth_key/manifests/init.pp | cut -d"'" -f2 | head -n1); \
	NEW_COMMIT=$$(git rev-parse HEAD); \
	sed -i -e "/.scriptrev = /s/$${OLD_COMMIT}/$${NEW_COMMIT}/" $(PUPPET_PATH)/dist/openpgp_auth_key/manifests/init.pp; \
	{ printf "openpgp_auth_key: update\n\n" ; git shortlog $${OLD_COMMIT}..$${NEW_COMMIT} ; } | git -C $(PUPPET_PATH) commit --signoff dist/openpgp_auth_key/manifests/init.pp -F -;

clean:
	rm -rf gnupghome ldap.txt signed.txt to-send.txt

.PHONY: all check clean
