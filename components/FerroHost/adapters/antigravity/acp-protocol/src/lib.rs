//! Pure, zero-IO JSON-RPC 2.0 ACP wire codec, capability/config validation, and deterministic
//! turn-state reducer for the Antigravity CLI (`agy acp`).

pub mod capabilities;
pub mod config;
pub mod error;
pub mod identity;
pub mod messages;
pub mod turn_state;
pub mod unique_json;

pub use capabilities::{
    ACP_PROTOCOL_VERSION, AcpAgentCapabilities, AcpAuthMethod, AcpOperation, AcpOperationStatus,
    AcpOperationSupport, InitializeResult, verify_required_capabilities,
};
pub use config::{
    AcpConfigAxis, AcpConfigOptionValue, AcpLaunchPosture, AcpSessionConfig, AcpTierInfo,
};
pub use error::{
    AcpProtocolError, ERR_AUTH_REQUIRED, ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND,
    ERR_SESSION_NOT_FOUND, MAX_RPC_ERROR_MESSAGE_CHARS, RpcErrorObject, classify_rpc_error,
    classify_rpc_error_value, sanitize_error_message,
};
pub use identity::AcpSessionId;
pub use messages::{
    AcpAvailableCommand, AcpPermissionOption, AcpPermissionOptionKind, AcpPermissionRequest,
    AcpPermissionToolCall, AcpSessionInfo, AcpSessionUpdate, AcpSessionUpdateKind, AcpStopReason,
    AcpToolCall, AcpToolCallStatus, AcpToolCallUpdate, AcpTurnUsage, AcpUsageUpdate,
    IncomingMessage, PromptResult, RpcId, SessionForkResult, SessionListResult, SessionLoadResult,
    SessionNewResult, SessionResumeResult, SetConfigOptionResult, decode_incoming_line,
    decode_permission_request, decode_prompt_result, decode_session_fork_result,
    decode_session_list_result, decode_session_load_result, decode_session_new_result,
    decode_session_resume_result, decode_session_update, decode_set_config_option_result,
    encode_initialize, encode_permission_cancelled, encode_permission_selected,
    encode_session_cancel, encode_session_close, encode_session_fork, encode_session_list,
    encode_session_load, encode_session_new, encode_session_prompt, encode_session_resume,
    encode_set_config_option, encode_set_mode, prompt_meta_with_request_id,
};
pub use turn_state::{
    AcpTurnTracker, ActivePrompt, PendingAcpPermission, UnconfirmedDeliveryFence, reconcile_replay,
};
pub use unique_json::{MAX_FRAME_BYTES, parse_unique_json_frame, validate_frame};
