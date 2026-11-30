# Storage encryption

All uploads through the regular DCAS API are wrapped in AES-256-GCM before
erasure coding, PoR tagging, and writing to storage nodes. The API decrypts
regular file downloads after retrieving the stored data. Public-file CIDs and
reported sizes still describe the original content; shard hashes and PoR
sectors cover the encrypted storage envelope.

The randomized envelope intentionally prevents deduplication of equal plaintext
chunks across different files. Re-uploading an already encrypted public file
through the same API reuses its existing stored copy.

## Storage key

For local development, the API creates a random 32-byte key at `.dcas-storage-key` inside the configured network directory. Key-file permissions are restricted to the service account (POSIX mode `0600`; Windows inherited ACLs removed and access granted to the current account and `SYSTEM`). This does not encrypt the key at rest. Keep it private and preserve it in a protected, encrypted backup; losing or replacing it makes API-uploaded files unreadable.

For deployment, set `DCAS_STORAGE_ENCRYPTION_KEY` to a stable URL-safe base64 encoding of a random 32-byte key, or set `DCAS_STORAGE_KEY_FILE` to a protected persistent key-file path. Do not commit the key or expose it to storage-node operators. Back it up securely.

This layer protects stored bytes from storage nodes, but does not make the API operator untrusted or blind: regular uploads reach the API as plaintext, and the API holds the storage key.

Files written before storage encryption was enabled are not converted automatically and may still be stored as plaintext. The `--migrate-shared-storage` command migrates legacy shared-space files; those records remain in storage but are no longer available through the web app. For legacy public files, upload a new encrypted copy and verify it before retiring the old manifest and chunks. Preserve the storage key and backups securely.
