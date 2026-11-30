#!/usr/bin/env bash
set -euo pipefail

VM_NAME="${MEDUWIRE_GCP_VM:-meduwire-relay-vm}"
ZONE="${MEDUWIRE_GCP_ZONE:-us-central1-a}"
REMOTE_DIR="${MEDUWIRE_REMOTE_DIR:-~/meduwire}"

echo ">>> Packaging workspace (excluding target/ and local DBs)..."
ARCHIVE="/tmp/meduwire-src.tar.gz"
tar --exclude='./target' \
    --exclude='./tools' \
    --exclude='./*.db' \
    --exclude='./*.db-*' \
    --exclude='./.git' \
    -czf "$ARCHIVE" .

echo ">>> Uploading source archive to $VM_NAME ($ZONE)..."
gcloud compute ssh "$VM_NAME" --zone="$ZONE" --command="mkdir -p $REMOTE_DIR"
gcloud compute scp "$ARCHIVE" "$VM_NAME:/tmp/meduwire-src.tar.gz" --zone="$ZONE"

echo ">>> Extracting and starting meduwire-relay + Caddy..."
gcloud compute ssh "$VM_NAME" --zone="$ZONE" --command="
  cd $REMOTE_DIR &&
  tar -xzf /tmp/meduwire-src.tar.gz &&
  rm -f /tmp/meduwire-src.tar.gz &&
  sudo docker compose up -d --build &&
  sudo docker compose ps
"

rm -f "$ARCHIVE"
echo ">>> Deploy complete! Tail logs with:"
echo "    gcloud compute ssh $VM_NAME --zone=$ZONE --command='cd $REMOTE_DIR && sudo docker compose logs -f'"
