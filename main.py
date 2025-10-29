import functions_framework
import hashlib
import json
import base64
import datetime
import os

from google.cloud import storage
from google.cloud import kms

# --- Initialize Global Clients ---
storage_client = storage.Client()
kms_client = kms.KeyManagementServiceClient()

# --- Configuration (Set as Environment Variables) ---
MANIFEST_BUCKET_NAME = os.environ.get("MANIFEST_BUCKET_NAME")
KMS_KEY_NAME = os.environ.get("KMS_KEY_NAME") # Full resource name

# This file acts as a "pointer" to the last manifest created.
LATEST_MANIFEST_POINTER_FILE = "LATEST_MANIFEST.txt"


@functions_framework.cloud_event
def create_log_manifest(cloud_event):
    """
    Triggered by a new log file in a GCS bucket. This function:
    1. Calculates the SHA-256 hash of the new log file.
    2. Finds the hash of the *previous* manifest to create a chain.
    3. Creates a new manifest JSON object with this information.
    4. Signs the new manifest with Cloud KMS (HSM).
    5. Writes the new manifest, its signature, and updates the "latest" pointer.
    """
    
    # --- 1. Get Event Data ---
    try:
        data = cloud_event.data
        source_bucket_name = data["bucket"]
        log_file_name = data["name"]
    except KeyError:
        print("Error: Invalid CloudEvent data received.")
        return

    # --- 2. Configuration & Loop Prevention ---
    if not all([MANIFEST_BUCKET_NAME, KMS_KEY_NAME]):
        print("Error: MANIFEST_BUCKET_NAME or KMS_KEY_NAME env vars not set.")
        raise RuntimeError("Missing environment configuration.")

    if source_bucket_name == MANIFEST_BUCKET_NAME:
        print(f"File {log_file_name} is in the manifest bucket. Ignoring.")
        return

    print(f"Processing new log file: gs://{source_bucket_name}/{log_file_name}")

    try:
        # --- 3. Calculate Log File Hash ---
        print(f"Calculating hash for {log_file_name}...")
        log_file_hash = _calculate_gcs_file_hash(source_bucket_name, log_file_name)
        print(f"Log file hash: {log_file_hash}")

        # --- 4. Get Previous Manifest Hash (The Chain) ---
        print("Fetching previous manifest hash...")
        prev_manifest_hash = _get_previous_manifest_hash()
        print(f"Previous manifest hash: {prev_manifest_hash}")

        # --- 5. Create New Manifest ---
        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
        
        manifest_content = {
            "timestamp": timestamp,
            "log_file_bucket": source_bucket_name,
            "log_file_name": log_file_name,
            "log_file_hash_sha256": log_file_hash,
            "previous_manifest_hash": prev_manifest_hash,
        }
        
        manifest_bytes = json.dumps(manifest_content, indent=2).encode("utf-8")
        
        # --- 6. Sign Manifest with KMS ---
        # This is the core "verifiability" step.
        print("Signing new manifest with KMS...")
        signature_b64 = _sign_with_kms(manifest_bytes)

        # --- 7. Atomically Write Manifest, Signature, and Pointer ---
        print("Writing new manifest, signature, and updating pointer...")
        
        new_manifest_name = f"manifest-{timestamp.replace(':', '-')}.json"
        
        _write_manifest_files(
            new_manifest_name, 
            manifest_bytes, 
            signature_b64
        )

        print(f"Successfully processed and signed log file: {log_file_name}")

    except Exception as e:
        print(f"Critical error processing {log_file_name}: {e}")
        raise


def _calculate_gcs_file_hash(bucket_name, file_name):
    """Streams a GCS file and returns its hex SHA-256 hash."""
    bucket = storage_client.bucket(bucket_name)
    blob = bucket.blob(file_name)
    sha256_hash = hashlib.sha256()

    with blob.open("rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256_hash.update(chunk)
    
    return sha256_hash.hexdigest()


def _get_previous_manifest_hash():
    """
    Finds the name of the last manifest from the pointer file,
    then calculates and returns its hash.
    """
    manifest_bucket = storage_client.bucket(MANIFEST_BUCKET_NAME)
    pointer_blob = manifest_bucket.blob(LATEST_MANIFEST_POINTER_FILE)

    try:
        latest_manifest_name = pointer_blob.download_as_text().strip()
        print(f"Found previous manifest pointer: {latest_manifest_name}")
        
        return _calculate_gcs_file_hash(MANIFEST_BUCKET_NAME, latest_manifest_name)
        
    except Exception as e:
        print(f"Could not find pointer file: {e}. Assuming first run.")
        return "0" * 64 # Genesis hash


def _sign_with_kms(data_bytes):
    """
    Hashes the data, signs the hash with KMS, and returns
    the base64-encoded signature.
    """
    data_hash = hashlib.sha256(data_bytes).digest()

    request = {
        "name": KMS_KEY_NAME,
        "digest": {"sha256": data_hash},
    }
    
    # This API call performs the signing inside the HSM
    response = kms_client.asymmetric_sign(request=request)
    
    # Official Documentation for this action:
    # https://cloud.google.com/kms/docs/creating-digital-signatures
    
    return base64.b64encode(response.signature).decode("utf-8")


def _write_manifest_files(manifest_name, manifest_bytes, signature_b64):
    """
    Writes the manifest, its signature, and updates the pointer file.
    """
    manifest_bucket = storage_client.bucket(MANIFEST_BUCKET_NAME)
    
    # 1. Write the new manifest
    manifest_blob = manifest_bucket.blob(manifest_name)
    manifest_blob.upload_from_string(
        data=manifest_bytes, 
        content_type="application/json"
    )
    
    # 2. Write the detached signature
    sig_name = f"{manifest_name}.sig"
    sig_blob = manifest_bucket.blob(sig_name)
    sig_blob.upload_from_string(
        data=signature_b64, 
        content_type="text/plain"
    )
    
    # 3. Update the pointer file
    pointer_blob = manifest_bucket.blob(LATEST_MANIFEST_POINTER_FILE)
    pointer_blob.upload_from_string(
        data=manifest_name, 
        content_type="text/plain"
    )
