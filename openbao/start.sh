#!/bin/sh
# Agent が起動する。S3 の鍵が入れ替わると、Litestream ごと再起動する。
set -eu
export SSL_CERT_FILE_S3=/etc/openbao/s3-trust.crt
CASDOOR_NB_ADDR="$RCLONE_NB_ADDR" NBTCP_TLS_NAME=rclone.netbird.cloud NBTCP_TLS_CA="$SSL_CERT_FILE_S3" nbtcp --check
# 復元元が無いときは失敗して止まる（空の DB で起動しない）
SSL_CERT_FILE="$SSL_CERT_FILE_S3" litestream restore -config /etc/litestream.yml -if-db-not-exists /data/casdoor.db
# Casdoor の外向きの通信の信頼は変えないように、Litestream の子では SSL_CERT_FILE を外す
SSL_CERT_FILE="$SSL_CERT_FILE_S3" exec litestream replicate -config /etc/litestream.yml -exec "env -u SSL_CERT_FILE /app/gate"
