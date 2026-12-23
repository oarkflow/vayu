# ACME staging check

Needs a public DNS name pointing at the host and ports 80/443 reachable.
Configure the app's ACME manager with the Let's Encrypt **staging** directory
(`https://acme-staging-v02.api.letsencrypt.org/directory`), start it, then:

    curl -vk https://YOUR.NAME/ 2>&1 | grep -i "issuer"

Expect a `(STAGING)` issuer. Restart and confirm the cached certificate is
reused (no new order in the logs). Switch to production only after both pass.
