#!/bin/sh
# Start or stop the OpenLDAP container used by pytest -m directory.
# The image is pinned by digest. memberOf is switched to groupOfNames,
# then tests/fixtures/directory.ldif is loaded. Nothing here is a real directory.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
image=osixia/openldap@sha256:18742e9c449c9c1afe129d3f2f3ee15fb34cc43e5f940a20f3399728f41d7c28
name=hass-ldap-auth-directory
dead=hass-ldap-auth-directory-stopped
port=1636
dead_port=1637
work=$root/.cache/directory
admin_dn="cn=admin,dc=example,dc=com"
admin_password=admin-example-password
bind_dn="uid=auth,ou=services,dc=example,dc=com"
bind_password=correct-horse-battery

wait_for_directory() {
  i=0
  while [ "$i" -lt 60 ]; do
    if docker exec "$name" ldapsearch -x -LLL -H ldap://localhost:389 \
      -D "$admin_dn" -w "$admin_password" -b "dc=example,dc=com" -s base dn \
      >/dev/null 2>&1; then
      return 0
    fi
    i=$((i + 1))
    sleep 2
  done
  echo "OpenLDAP did not accept a search within 120 seconds" >&2
  docker logs "$name" 2>&1 | tail -n 40 >&2 || true
  return 1
}

prepare_mount() {
  mkdir -p "$work/certs"
  # The image chowns the mount to the openldap user. A later run cannot
  # delete those files as the invoking user, so remove the directory
  # from a root process in the same image.
  if [ -d "$work/mount" ] && [ ! -w "$work/mount" ]; then
    docker run --rm --user 0 --entrypoint rm \
      -v "$work:/work" "$image" -rf /work/mount
  fi
  mkdir -p "$work/mount"
  rm -f "$work/certs"/* "$work/mount"/*
}

wait_for_tls() {
  i=0
  while [ "$i" -lt 30 ]; do
    if openssl s_client -connect "127.0.0.1:${port}" \
      -servername ldap.example.com \
      -CAfile "$work/ca.crt" \
      -verify_return_error </dev/null >/dev/null 2>&1; then
      return 0
    fi
    i=$((i + 1))
    sleep 1
  done
  echo "LDAPS did not present a verifiable certificate" >&2
  docker logs "$name" 2>&1 | tail -n 40 >&2 || true
  return 1
}

up() {
  prepare_mount
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$work/certs/ca.key" -out "$work/certs/ca.crt" -days 30 \
    -subj "/CN=Example Test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$work/certs/ldap.key" -out "$work/certs/ldap.csr" \
    -subj "/CN=ldap.example.com" >/dev/null 2>&1
  cat > "$work/certs/san.cnf" << 'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:ldap.example.com,IP:127.0.0.1
EOF
  openssl x509 -req -in "$work/certs/ldap.csr" \
    -CA "$work/certs/ca.crt" -CAkey "$work/certs/ca.key" -CAcreateserial \
    -out "$work/certs/ldap.crt" -days 30 \
    -extfile "$work/certs/san.cnf" >/dev/null 2>&1
  cp "$work/certs/ca.crt" "$work/certs/ldap.crt" "$work/certs/ldap.key" "$work/mount/"
  # A present DH file keeps the image from generating one. That generation
  # blocks LDAPS, and the plain LDAP port is already up while it runs.
  cp "$root/tests/fixtures/dhparam.pem" "$work/mount/dhparam.pem"
  chmod 644 "$work/mount"/*
  cp "$work/certs/ca.crt" "$work/ca.crt"

  docker rm -f "$name" "$dead" >/dev/null 2>&1 || true
  docker run -d --name "$name" \
    -p "127.0.0.1:${port}:636" \
    -v "$work/mount:/container/service/slapd/assets/certs" \
    -e LDAP_ORGANISATION=Example \
    -e LDAP_DOMAIN=example.com \
    -e LDAP_ADMIN_PASSWORD="$admin_password" \
    -e LDAP_TLS_VERIFY_CLIENT=never \
    -e LDAP_TLS_CRT_FILENAME=ldap.crt \
    -e LDAP_TLS_KEY_FILENAME=ldap.key \
    -e LDAP_TLS_CA_CRT_FILENAME=ca.crt \
    -e LDAP_TLS_DH_PARAM_FILENAME=dhparam.pem \
    "$image" >/dev/null
  wait_for_directory
  wait_for_tls

  docker cp "$root/tests/fixtures/memberof.ldif" "$name:/tmp/memberof.ldif"
  docker exec "$name" ldapmodify -Q -Y EXTERNAL -H ldapi:/// -f /tmp/memberof.ldif >/dev/null
  docker cp "$root/tests/fixtures/service-read.ldif" "$name:/tmp/service-read.ldif"
  docker exec "$name" ldapmodify -Q -Y EXTERNAL -H ldapi:/// -f /tmp/service-read.ldif >/dev/null

  awk 'BEGIN{RS=""; ORS="\n\n"} !/^dn: dc=example,dc=com\n/' \
    "$root/tests/fixtures/directory.ldif" > "$work/data.ldif"
  docker cp "$work/data.ldif" "$name:/tmp/directory.ldif"
  docker exec "$name" ldapadd -x -H ldap://localhost:389 \
    -D "$admin_dn" -w "$admin_password" -f /tmp/directory.ldif >/dev/null

  found=$(docker exec "$name" ldapsearch -x -LLL -H ldap://localhost:389 \
    -D "$bind_dn" -w "$bind_password" \
    -b "ou=users,dc=example,dc=com" "(uid=ada)" memberOf)
  printf '%s\n' "$found" | grep -q "cn=parents,ou=groups,dc=example,dc=com"

  docker run -d --name "$dead" -p "127.0.0.1:${dead_port}:636" "$image" >/dev/null
  docker rm -f "$dead" >/dev/null

  cat > "$work/env" << EOF
LDAP_DIRECTORY_URL=ldaps://ldap.example.com:${port}
LDAP_DIRECTORY_CA=${work}/ca.crt
LDAP_DIRECTORY_DEAD_URL=ldaps://127.0.0.1:${dead_port}
EOF
  echo "Directory is ready on port ${port}"
}

down() {
  docker rm -f "$name" "$dead" >/dev/null 2>&1 || true
}

case ${1:-} in
  up) up ;;
  down) down ;;
  *)
    echo "usage: scripts/directory.sh up|down" >&2
    exit 2
    ;;
esac
