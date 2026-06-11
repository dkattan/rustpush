use std::sync::Arc;

use cloudkit_proto::{
    base64_encode, record, retrieve_changes_response::RecordChange, Record,
};
use omnisette::AnisetteProvider;
use plist::Value as PlistValue;
use prost::Message;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::{
    cloudkit::{
        pcs_keys_for_record, CloudKitClient, CloudKitContainer, CloudKitOpenContainer,
        CloudKitSession, FetchRecordChangesOperation, FetchZoneOperation, NO_ASSETS,
    },
    keychain::KeychainClient,
    pcs::{PCSEncryptor, PCSPrivateKey, PCSService},
    PushError,
};

pub const REMINDERS_ZONE: &str = "Reminders";
pub const REMINDERS_SERVICE: PCSService = PCSService {
    name: "com.apple.reminders",
    view_hint: "PCS-CloudKit",
    zone: "ProtectedCloudStorage",
    r#type: 210,
    keychain_type: 65746,
    v2: false,
    global_record: true,
};

const REMINDERS_CONTAINER: CloudKitContainer = CloudKitContainer {
    database_type: cloudkit_proto::request_operation::header::Database::PrivateDb,
    bundleid: "com.apple.remindd",
    containerid: "com.apple.reminders",
    env: cloudkit_proto::request_operation::header::ContainerEnvironment::Production,
};

const APPLE_EPOCH_OFFSET_SECONDS: f64 = 978_307_200.0;
const MAX_PREVIEW_CHARS: usize = 160;
const MAX_LIST_PREVIEW_ITEMS: usize = 5;

#[derive(Debug, Clone)]
pub struct RemindersProbeRequest {
    pub zone_name: String,
    pub continuation_token: Option<Vec<u8>>,
    pub max_changes: Option<u32>,
    pub newest_first: bool,
}

impl RemindersProbeRequest {
    pub fn new() -> Self {
        Self {
            zone_name: REMINDERS_ZONE.to_string(),
            continuation_token: None,
            max_changes: Some(25),
            newest_first: true,
        }
    }
}

impl Default for RemindersProbeRequest {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemindersServiceKeyInfo {
    pub key_name: String,
    pub zone: String,
    pub view_hint: String,
    pub service_name: String,
    pub service_type: i64,
    pub keychain_type: i32,
    pub current_key_uuid: Option<String>,
    pub current_key_variant: Option<String>,
    pub current_key_pcs_service: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemindersZoneSummary {
    pub zone_name: String,
    pub owner_name: Option<String>,
    pub zone_protection_tag: Option<String>,
    pub record_protection_tag: Option<String>,
    pub zone_key_count: usize,
    pub default_record_key_count: usize,
    pub zone_roll_count: u32,
    pub record_roll_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemindersRecordFieldSummary {
    pub name: String,
    pub value_type: String,
    pub is_encrypted: bool,
    pub list_len: usize,
    pub raw_bytes_len: Option<usize>,
    pub preview: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemindersRecordChangeSummary {
    pub record_name: String,
    pub record_type: Option<String>,
    pub deleted: bool,
    pub etag: Option<String>,
    pub created_by: Option<String>,
    pub modified_by: Option<String>,
    pub created_at_unix_seconds: Option<f64>,
    pub modified_at_unix_seconds: Option<f64>,
    pub field_summaries: Vec<RemindersRecordFieldSummary>,
    pub decryption_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemindersCloudKitProbe {
    pub service: RemindersServiceKeyInfo,
    pub zone: RemindersZoneSummary,
    pub response_status: i32,
    pub continuation_token_base64: Option<String>,
    pub bundled_asset_count: usize,
    pub changed_deltas_count: usize,
    pub pending_archived_records: bool,
    pub changes: Vec<RemindersRecordChangeSummary>,
}

pub struct RemindersClient<P: AnisetteProvider> {
    pub container: Mutex<Option<Arc<CloudKitOpenContainer<'static, P>>>>,
    pub client: Arc<CloudKitClient<P>>,
    pub keychain: Arc<KeychainClient<P>>,
}

impl<P: AnisetteProvider> RemindersClient<P> {
    pub fn new(client: Arc<CloudKitClient<P>>, keychain: Arc<KeychainClient<P>>) -> Self {
        Self {
            container: Mutex::new(None),
            client,
            keychain,
        }
    }

    pub async fn get_container(&self) -> Result<Arc<CloudKitOpenContainer<'static, P>>, PushError> {
        let mut locked = self.container.lock().await;
        if let Some(container) = &*locked {
            return Ok(container.clone());
        }

        *locked = Some(Arc::new(
            REMINDERS_CONTAINER.init(self.client.clone()).await?,
        ));
        Ok(locked.clone().unwrap())
    }

    pub async fn probe(
        &self,
        mut request: RemindersProbeRequest,
    ) -> Result<RemindersCloudKitProbe, PushError> {
        if request.zone_name.trim().is_empty() {
            request.zone_name = REMINDERS_ZONE.to_string();
        }

        let service = self.inspect_service_key().await?;
        let container = self.get_container().await?;
        let zone_identifier = container.private_zone(request.zone_name.clone());
        let _zone = container
            .perform(
                &CloudKitSession::new(),
                FetchZoneOperation::new(zone_identifier.clone()),
            )
            .await?;

        let zone_config = container
            .get_zone_encryption_config(&zone_identifier, &self.keychain, &REMINDERS_SERVICE)
            .await?;
        let zone_summary = RemindersZoneSummary {
            zone_name: request.zone_name,
            owner_name: zone_identifier
                .owner_identifier
                .as_ref()
                .and_then(identifier_name),
            zone_protection_tag: zone_config.zone_protection_tag().map(str::to_string),
            record_protection_tag: zone_config.record_protection_tag().map(str::to_string),
            zone_key_count: zone_config.zone_key_count(),
            default_record_key_count: zone_config.default_record_key_count(),
            zone_roll_count: zone_config.zone_roll_count(),
            record_roll_count: zone_config.record_roll_count(),
        };

        let (bundled_assets, response) = container
            .perform(
                &CloudKitSession::new(),
                FetchRecordChangesOperation(cloudkit_proto::RetrieveChangesRequest {
                    sync_continuation_token: request.continuation_token,
                    zone_identifier: Some(zone_identifier),
                    requested_fields: None,
                    max_changes: request.max_changes,
                    requested_changes_types: Some(3),
                    assets_to_download: Some(NO_ASSETS.clone()),
                    newest_first: Some(request.newest_first),
                    ignore_calling_device_changes: None,
                    include_mergeable_deltas: None,
                }),
            )
            .await?;

        let changes = response
            .change
            .iter()
            .map(|change| summarize_change(change, &zone_config))
            .collect();

        Ok(RemindersCloudKitProbe {
            service,
            zone: zone_summary,
            response_status: response.status(),
            continuation_token_base64: response
                .sync_continuation_token
                .as_ref()
                .map(|token| base64_encode(token)),
            bundled_asset_count: bundled_assets.len(),
            changed_deltas_count: response.changed_deltas.len(),
            pending_archived_records: response.pending_archived_records.unwrap_or(false),
            changes,
        })
    }

    async fn inspect_service_key(&self) -> Result<RemindersServiceKeyInfo, PushError> {
        let current_key_name =
            format!("com.apple.ProtectedCloudStorage-{}", REMINDERS_SERVICE.name);
        let state = self.keychain.state.read().await;
        let zone = state
            .items
            .get(REMINDERS_SERVICE.zone)
            .ok_or_else(|| PushError::KeyNotFound(REMINDERS_SERVICE.zone.to_string()))?;
        let current_key_uuid = zone.current_keys.get(&current_key_name).cloned();
        let current_key = zone
            .get_current_key(&current_key_name)
            .ok_or_else(|| PushError::KeyNotFound(current_key_name.clone()))?;
        let decoded = PCSPrivateKey::from_dict(current_key, &state);
        let current_key_variant = Some(if matches!(decoded, PCSPrivateKey::V1 { .. }) {
            "v1".to_string()
        } else {
            "v2".to_string()
        });
        let current_key_pcs_service = decoded.public().ok().map(|public| public.pcsservice());

        Ok(RemindersServiceKeyInfo {
            key_name: current_key_name,
            zone: REMINDERS_SERVICE.zone.to_string(),
            view_hint: REMINDERS_SERVICE.view_hint.to_string(),
            service_name: REMINDERS_SERVICE.name.to_string(),
            service_type: REMINDERS_SERVICE.r#type,
            keychain_type: REMINDERS_SERVICE.keychain_type,
            current_key_uuid,
            current_key_variant,
            current_key_pcs_service,
        })
    }
}

fn summarize_change(
    change: &RecordChange,
    zone_config: &crate::cloudkit::PCSZoneConfig,
) -> RemindersRecordChangeSummary {
    let record_name = change
        .identifier
        .as_ref()
        .and_then(record_identifier_name)
        .unwrap_or_else(|| "<unknown>".to_string());

    let Some(record) = &change.record else {
        return RemindersRecordChangeSummary {
            record_name,
            record_type: None,
            deleted: true,
            etag: None,
            created_by: None,
            modified_by: None,
            created_at_unix_seconds: None,
            modified_at_unix_seconds: None,
            field_summaries: vec![],
            decryption_error: None,
        };
    };

    let decryptor = match pcs_keys_for_record(record, zone_config) {
        Ok(decryptor) => Some(decryptor),
        Err(err) => {
            return RemindersRecordChangeSummary {
                record_name,
                record_type: record
                    .r#type
                    .as_ref()
                    .map(|record_type| record_type.name().to_string()),
                deleted: false,
                etag: record.etag.clone(),
                created_by: record.created_by.as_ref().and_then(identifier_name),
                modified_by: record.modified_by.as_ref().and_then(identifier_name),
                created_at_unix_seconds: record
                    .time_statistics
                    .as_ref()
                    .and_then(|stats| stats.creation.as_ref())
                    .and_then(apple_date_to_unix_seconds),
                modified_at_unix_seconds: record
                    .time_statistics
                    .as_ref()
                    .and_then(|stats| stats.modification.as_ref())
                    .and_then(apple_date_to_unix_seconds),
                field_summaries: vec![],
                decryption_error: Some(err.to_string()),
            };
        }
    };

    RemindersRecordChangeSummary {
        record_name,
        record_type: record
            .r#type
            .as_ref()
            .map(|record_type| record_type.name().to_string()),
        deleted: false,
        etag: record.etag.clone(),
        created_by: record.created_by.as_ref().and_then(identifier_name),
        modified_by: record.modified_by.as_ref().and_then(identifier_name),
        created_at_unix_seconds: record
            .time_statistics
            .as_ref()
            .and_then(|stats| stats.creation.as_ref())
            .and_then(apple_date_to_unix_seconds),
        modified_at_unix_seconds: record
            .time_statistics
            .as_ref()
            .and_then(|stats| stats.modification.as_ref())
            .and_then(apple_date_to_unix_seconds),
        field_summaries: record
            .record_field
            .iter()
            .map(|field| summarize_field(field, decryptor.as_ref()))
            .collect(),
        decryption_error: None,
    }
}

fn summarize_field(
    field: &record::Field,
    encryptor: Option<&PCSEncryptor>,
) -> RemindersRecordFieldSummary {
    let name = field_name(field);
    let value = field.value.as_ref();
    let value_type = value
        .map(field_value_type_name)
        .unwrap_or_else(|| "NO_VALUE".to_string());
    let is_encrypted = value.and_then(|value| value.is_encrypted).unwrap_or(false);
    let list_len = value.map(|value| value.list_values.len()).unwrap_or(0);
    let raw_bytes_len = value.and_then(|value| value.bytes_value.as_ref().map(Vec::len));
    let preview = value.and_then(|value| summarize_value(value, &name, encryptor, 0));

    RemindersRecordFieldSummary {
        name,
        value_type,
        is_encrypted,
        list_len,
        raw_bytes_len,
        preview,
    }
}

fn summarize_value(
    value: &record::field::Value,
    field_name: &str,
    encryptor: Option<&PCSEncryptor>,
    depth: usize,
) -> Option<String> {
    if depth > 2 {
        return Some("…".to_string());
    }

    if let Some(string_value) = &value.string_value {
        return Some(truncate_preview(string_value.clone()));
    }
    if let Some(signed_value) = value.signed_value {
        return Some(signed_value.to_string());
    }
    if let Some(double_value) = value.double_value {
        return Some(double_value.to_string());
    }
    if let Some(date_value) = &value.date_value {
        if let Some(unix_seconds) = apple_date_to_unix_seconds(date_value) {
            return Some(unix_seconds.to_string());
        }
    }
    if let Some(reference_value) = &value.reference_value {
        return Some(reference_summary(reference_value));
    }
    if let Some(location_value) = &value.location_value {
        return Some(format!(
            "{},{}",
            location_value.lattitude.unwrap_or_default(),
            location_value.longitude.unwrap_or_default()
        ));
    }
    if let Some(asset_value) = &value.asset_value {
        return Some(format!(
            "asset(owner={}, size={}, download_request={})",
            asset_value.owner.clone().unwrap_or_default(),
            asset_value.size.unwrap_or_default(),
            asset_value
                .download_request
                .as_ref()
                .map(|request| request.len())
                .unwrap_or_default()
        ));
    }
    if value.package_value.is_some() {
        return Some("package".to_string());
    }
    if !value.list_values.is_empty() {
        let mut previews = value
            .list_values
            .iter()
            .take(MAX_LIST_PREVIEW_ITEMS)
            .filter_map(|item| summarize_value(item, field_name, encryptor, depth + 1))
            .collect::<Vec<_>>();
        if value.list_values.len() > MAX_LIST_PREVIEW_ITEMS {
            previews.push("…".to_string());
        }
        return Some(format!("[{}]", previews.join(", ")));
    }
    if let Some(bytes) = &value.bytes_value {
        if value.is_encrypted.unwrap_or(false) {
            let Some(encryptor) = encryptor else {
                return Some(format!("{} bytes (encrypted)", bytes.len()));
            };
            let decrypted = match encryptor.decrypt_data_result(bytes, field_name) {
                Ok(bytes) => bytes,
                Err(err) => {
                    return Some(format!(
                        "{} bytes (encrypted; decrypt failed: {err})",
                        bytes.len()
                    ));
                }
            };
            return Some(describe_encrypted_payload(value, &decrypted));
        }
        return Some(describe_bytes(bytes));
    }

    None
}

fn describe_encrypted_payload(value: &record::field::Value, bytes: &[u8]) -> String {
    use cloudkit_proto::record::field::value::Type as FieldType;

    let field_type = value
        .r#type
        .and_then(|value_type| FieldType::try_from(value_type).ok());
    match field_type {
        Some(FieldType::StringType) | Some(FieldType::Int64Type) | Some(FieldType::DateType) => {
            if let Ok(decrypted_value) = record::field::EncryptedValue::decode(bytes) {
                if let Some(string_value) = decrypted_value.string_value {
                    return truncate_preview(string_value);
                }
                if let Some(signed_value) = decrypted_value.signed_value {
                    return signed_value.to_string();
                }
                if let Some(date_value) = decrypted_value.date_value {
                    if let Some(unix_seconds) = apple_date_to_unix_seconds(&date_value) {
                        return unix_seconds.to_string();
                    }
                }
            }
            describe_bytes(bytes)
        }
        _ => describe_bytes(bytes),
    }
}

fn describe_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "0 bytes".to_string();
    }

    if let Ok(json_value) = serde_json::from_slice::<serde_json::Value>(bytes) {
        return truncate_preview(json_value.to_string());
    }

    if let Ok(text) = std::str::from_utf8(bytes) {
        return truncate_preview(text.replace('\n', "\\n"));
    }

    if bytes.starts_with(b"bplist") {
        if let Ok(plist_value) = plist::from_bytes::<PlistValue>(bytes) {
            if let Ok(serialized) = serde_json::to_string(&plist_value) {
                return truncate_preview(serialized);
            }
        }
    }

    let prefix_len = bytes.len().min(24);
    let suffix = if bytes.len() > prefix_len { "…" } else { "" };
    format!(
        "{} bytes base64={}{}",
        bytes.len(),
        base64_encode(&bytes[..prefix_len]),
        suffix
    )
}

fn reference_summary(reference: &record::Reference) -> String {
    let record_name = reference
        .record_identifier
        .as_ref()
        .and_then(record_identifier_name)
        .unwrap_or_else(|| "<unknown>".to_string());
    let reference_type = reference
        .r#type
        .and_then(|value_type| record::reference::Type::try_from(value_type).ok())
        .map(|value_type| value_type.as_str_name().to_string())
        .unwrap_or_else(|| "UNKNOWN".to_string());
    format!("{reference_type}:{record_name}")
}

fn field_value_type_name(value: &record::field::Value) -> String {
    value
        .r#type
        .and_then(|value_type| record::field::value::Type::try_from(value_type).ok())
        .map(|value_type| value_type.as_str_name().to_string())
        .unwrap_or_else(|| match value.r#type {
            Some(value_type) => format!("UNKNOWN({value_type})"),
            None => "UNSET".to_string(),
        })
}

fn field_name(field: &record::Field) -> String {
    field
        .identifier
        .as_ref()
        .map(|identifier| identifier.name().to_string())
        .unwrap_or_else(|| "<unnamed>".to_string())
}

fn identifier_name(identifier: &cloudkit_proto::Identifier) -> Option<String> {
    identifier.name.clone()
}

fn record_identifier_name(identifier: &cloudkit_proto::RecordIdentifier) -> Option<String> {
    identifier
        .value
        .as_ref()
        .map(|identifier| identifier.name().to_string())
}

fn apple_date_to_unix_seconds(date: &cloudkit_proto::Date) -> Option<f64> {
    date.time
        .map(|seconds| seconds + APPLE_EPOCH_OFFSET_SECONDS)
}

fn truncate_preview(mut preview: String) -> String {
    if preview.chars().count() <= MAX_PREVIEW_CHARS {
        return preview;
    }
    preview.truncate(
        preview
            .char_indices()
            .nth(MAX_PREVIEW_CHARS)
            .map(|(index, _)| index)
            .unwrap_or(preview.len()),
    );
    preview.push('…');
    preview
}

#[cfg(test)]
mod tests {
    use super::{
        describe_bytes, truncate_preview, MAX_PREVIEW_CHARS, REMINDERS_SERVICE, REMINDERS_ZONE,
    };

    #[test]
    fn reminders_constants_match_reversed_tuple() {
        assert_eq!(REMINDERS_ZONE, "Reminders");
        assert_eq!(REMINDERS_SERVICE.name, "com.apple.reminders");
        assert_eq!(REMINDERS_SERVICE.view_hint, "PCS-CloudKit");
        assert_eq!(REMINDERS_SERVICE.zone, "ProtectedCloudStorage");
        assert_eq!(REMINDERS_SERVICE.r#type, 210);
        assert_eq!(REMINDERS_SERVICE.keychain_type, 65746);
    }

    #[test]
    fn describe_bytes_formats_json() {
        assert_eq!(describe_bytes(br#"{"foo":"bar"}"#), r#"{"foo":"bar"}"#);
    }

    #[test]
    fn truncate_preview_caps_length() {
        let preview = truncate_preview("a".repeat(MAX_PREVIEW_CHARS + 10));
        assert!(preview.chars().count() <= MAX_PREVIEW_CHARS + 1);
        assert!(preview.ends_with('…'));
    }
}
