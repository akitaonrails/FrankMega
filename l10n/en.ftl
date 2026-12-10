# FrankMega English (en) Fluent Translations
# 1:1 port of config/locales/en.yml + ActiveRecord model validation messages

app_name = FrankMega

# shared.navbar
shared_navbar_admin = Admin
shared_navbar_profile = Profile
shared_navbar_terms = Terms of Service
shared_navbar_log_out = Log out

# shared.form_errors
shared_form_errors_heading =
    { $count ->
        [1] 1 error prohibited this from being saved:
       *[other] { $count } errors prohibited this from being saved:
    }

# shared.download_toast
shared_download_toast_file_downloaded = File downloaded

# shared.status
shared_status_active = Active
shared_status_inactive = Inactive
shared_status_expired = Expired
shared_status_exhausted = Exhausted
shared_status_enabled = Enabled
shared_status_disabled = Disabled
shared_status_banned = Banned
shared_status_pending = pending
shared_status_used = used

# shared.actions
shared_actions_edit = Edit
shared_actions_delete = Delete
shared_actions_cancel = Cancel
shared_actions_update = Update
shared_actions_back = Back
shared_actions_create = Create
shared_actions_remove = Remove
shared_actions_view = View
shared_actions_copy = Copy
shared_actions_download = Download

# shared.confirm
shared_confirm_delete_file = Delete this file?
shared_confirm_delete_account = Are you sure you want to permanently delete your account? All your files and data will be destroyed. This cannot be undone.
shared_confirm_revoke_invitation = Revoke this invitation?
shared_confirm_remove_passkey = Remove this passkey?
shared_confirm_disable_2fa = Are you sure you want to disable 2FA?
shared_confirm_ban_user = Ban this user? Their sessions will be destroyed.
shared_confirm_reset_password = Reset this user's password?
shared_confirm_remove_mime_type = Remove this MIME type?

# shared.storage
shared_storage_label = Storage
shared_storage_used = { $used } / { $total } used
shared_storage_almost_full = Storage almost full. Delete files to free up space.

# setup.new
setup_new_heading = Create your admin account
setup_new_token = Setup token
setup_new_submit = Create Admin Account

# sessions.new
sessions_new_heading = Sign in to your account
sessions_new_submit = Sign in
sessions_new_forgot_password = Forgot password?
sessions_new_passkey_button = Sign in with Passkey

# registrations.new
registrations_new_heading = Create your account
registrations_new_agree_to = I agree to the
registrations_new_terms_of_service = Terms of Service
registrations_new_submit = Create Account
registrations_new_already_have_account = Already have an account?
registrations_new_sign_in = Sign in

# passwords.new
passwords_new_heading = Reset Password
passwords_new_subtitle = Enter your email to receive reset instructions
passwords_new_submit = Send Reset Link
passwords_new_back_to_sign_in = Back to sign in

# passwords.edit
passwords_edit_heading = Set New Password
passwords_edit_subtitle = Enter your new password
passwords_edit_new_password = New Password
passwords_edit_submit = Reset Password

# two_factor.new
two_factor_new_heading = Enable Two-Factor Authentication
two_factor_new_instructions = Scan this QR code with your authenticator app (Google Authenticator, Authy, etc.)
two_factor_new_verification_code = Verification Code
two_factor_new_code_hint = Enter the 6-digit code from your authenticator app to confirm setup
two_factor_new_submit = Enable 2FA

# two_factor_sessions.new
two_factor_sessions_new_heading = Two-Factor Authentication
two_factor_sessions_new_subtitle = Enter the code from your authenticator app
two_factor_sessions_new_label = Authentication Code
two_factor_sessions_new_submit = Verify

# profiles.show
profiles_show_heading = Profile
profiles_show_change_password = Change Password
profiles_show_current_password = Current Password
profiles_show_new_password = New Password
profiles_show_update_password = Update Password
profiles_show_two_factor_auth = Two-Factor Authentication
profiles_show_enter_code_to_disable = Enter code to disable
profiles_show_disable_2fa = Disable 2FA
profiles_show_two_factor_description = Add an extra layer of security to your account.
profiles_show_enable_2fa = Enable 2FA
profiles_show_passkeys = Passkeys
profiles_show_add_passkey = Add Passkey
profiles_show_passkey_password_hint = Your current password is required to manage passkeys.
profiles_show_added_ago = Added { $time } ago
profiles_show_no_passkeys = No passkeys registered. Add one for passwordless login.
profiles_show_active_sessions = Active Sessions
profiles_show_current_session = (current)
profiles_show_delete_account = Delete Account
profiles_show_delete_account_warning = Permanently delete your account and all associated data, including uploaded files, sessions, and passkeys. This action cannot be undone.
profiles_show_delete_account_button = Delete My Account

# uploads.new
uploads_new_heading = Upload File
uploads_new_drag_drop = Drag and drop your file here, or
uploads_new_max_file_size = Max file size: { $size }
uploads_new_max_downloads = Max Downloads
uploads_new_ttl_hours = Expires After (hours)
uploads_new_submit = Upload & Share
uploads_new_active_files = Active Files
uploads_new_expired_exhausted = Expired / Exhausted
uploads_new_progress_idle = Ready
uploads_new_progress_preparing = Preparing upload...
uploads_new_progress_uploading = Uploading
uploads_new_progress_processing = Processing file...
uploads_new_error_too_large = File exceeds the maximum size of { $size }.
uploads_new_error_quota_exceeded = File exceeds your remaining storage quota.
uploads_new_error_invalid_filename = Filename contains invalid characters or is too long.

# uploads.chunked.errors
uploads_chunked_errors_empty_file = File is empty.
uploads_chunked_errors_too_large = File exceeds the maximum size of { $size }.
uploads_chunked_errors_quota_exceeded = File exceeds your remaining storage quota.
uploads_chunked_errors_invalid_size = Invalid file size.
uploads_chunked_errors_invalid_upload = Invalid upload.
uploads_chunked_errors_not_found = Upload session was not found or has expired.
uploads_chunked_errors_invalid_chunk = Invalid upload chunk.
uploads_chunked_errors_missing_chunk = Upload chunk is missing.
uploads_chunked_errors_chunk_too_large = Upload chunk is too large.
uploads_chunked_errors_chunk_size_mismatch = Upload chunk size does not match the expected size.
uploads_chunked_errors_too_many_pending = Too many pending uploads.
uploads_chunked_errors_pending_quota_exceeded = Pending uploads exceed your remaining storage quota.
uploads_chunked_errors_incomplete = Upload is incomplete ({ $count } chunks missing).
uploads_chunked_errors_size_mismatch = Uploaded chunks do not match the expected file size.

# uploads.show
uploads_show_heading = File Uploaded!
uploads_show_filename = Filename
uploads_show_size = Size
uploads_show_downloads = Downloads
uploads_show_expires = Expires
uploads_show_share_link = Share Link
uploads_show_qr_code = QR Code
uploads_show_back_to_home = Back to Home

# uploads.shared_file
uploads_shared_file_downloads = downloads

# terms.show
terms_show_heading = Terms of Service
terms_show_last_updated = Last updated: { $date }

# downloads.expired
downloads_expired_heading = Link Expired
downloads_expired_message = This download link is no longer available. It may have expired or reached its download limit.

# downloads.not_found
downloads_not_found_heading = Link Not Found
downloads_not_found_message = This download link doesn't exist. Please check the URL and try again.

# downloads.show
downloads_show_size = Size
downloads_show_downloads_remaining = Downloads remaining
downloads_show_download = Download
downloads_show_expiry_note = This link will expire automatically.
downloads_show_video_not_supported = Your browser does not support video playback.
downloads_show_audio_not_supported = Your browser does not support audio playback.

# dashboard.index
dashboard_index_heading = Dashboard
dashboard_index_upload_file = Upload File
dashboard_index_no_files = No files uploaded yet.
dashboard_index_upload_first = Upload your first file
dashboard_index_active_files = Active Files
dashboard_index_expired_exhausted = Expired / Exhausted

# admin.nav
admin_nav_users = Users
admin_nav_invitations = Invitations
admin_nav_files = Files
admin_nav_mime_types = MIME Types

# admin.users.index
admin_users_index_heading = Users
admin_users_index_email = Email
admin_users_index_role = Role
admin_users_index_status = Status
admin_users_index_usage = Usage
admin_users_index_created = Created
admin_users_index_actions = Actions

# admin.users.show
admin_users_show_heading = User Details
admin_users_show_role = Role
admin_users_show_status = Status
admin_users_show_two_factor = 2FA
admin_users_show_files = Files
admin_users_show_storage = Storage
admin_users_show_custom_quota = (custom)
admin_users_show_ban = Ban
admin_users_show_unban = Unban
admin_users_show_reset_password = Reset Password
admin_users_show_temp_password_heading = Temporary password (shown only once):
admin_users_show_temp_password_warning = Copy this password now. It will not be shown again.

# admin.users.edit
admin_users_edit_heading = Edit User
admin_users_edit_disk_quota_label = Disk Quota (GB)
admin_users_edit_disk_quota_hint = Leave blank to use system default

# admin.invitations.index
admin_invitations_index_heading = Invitations
admin_invitations_index_create_invitation = Create Invitation
admin_invitations_index_code = Code
admin_invitations_index_used_by = Used By
admin_invitations_index_status = Status
admin_invitations_index_expires = Expires
admin_invitations_index_actions = Actions
admin_invitations_index_revoke = Revoke

# admin.invitations.new
admin_invitations_new_heading = Create Invitation
admin_invitations_new_expires_at = Expires At

# admin.shared_files.index
admin_shared_files_index_heading = All Shared Files
admin_shared_files_index_file = File
admin_shared_files_index_user = User
admin_shared_files_index_downloads = Downloads
admin_shared_files_index_status = Status
admin_shared_files_index_actions = Actions

# admin.shared_files.show
admin_shared_files_show_heading = Shared File Details
admin_shared_files_show_filename = Filename
admin_shared_files_show_uploaded_by = Uploaded by
admin_shared_files_show_content_type = Content Type
admin_shared_files_show_file_size = File Size
admin_shared_files_show_downloads = Downloads
admin_shared_files_show_expires_at = Expires At
admin_shared_files_show_status = Status
admin_shared_files_show_download_hash = Download Hash
admin_shared_files_show_back_to_files = Back to Files

# admin.allowed_mime_types.index
admin_allowed_mime_types_index_heading = Allowed MIME Types
admin_allowed_mime_types_index_add_type = Add Type
admin_allowed_mime_types_index_mime_type = MIME Type
admin_allowed_mime_types_index_description = Description
admin_allowed_mime_types_index_status = Status
admin_allowed_mime_types_index_actions = Actions

# admin.allowed_mime_types.new
admin_allowed_mime_types_new_heading = Add MIME Type
admin_allowed_mime_types_new_mime_type_placeholder = e.g. application/pdf
admin_allowed_mime_types_new_description_placeholder = e.g. PDF Document
admin_allowed_mime_types_new_enabled = Enabled
admin_allowed_mime_types_new_submit = Add

# flash
flash_setup_create_notice = Admin account created. Welcome to FrankMega!
flash_setup_create_token_required = Setup is disabled until SETUP_TOKEN is configured and supplied.
flash_sessions_create_rate_limit = Try again later.
flash_sessions_create_invalid_credentials = Try another email address or password.
flash_sessions_create_account_suspended = Your account has been suspended.
flash_registrations_create_notice = Account created successfully.
flash_registrations_create_invalid_invitation = Invalid or expired invitation.
flash_passwords_create_rate_limit = Try again later.
flash_passwords_create_notice = Password reset instructions sent (if user with that email address exists).
flash_passwords_update_notice = Password has been reset.
flash_passwords_update_alert = Passwords did not match.
flash_passwords_invalid_token = Password reset link is invalid or has expired.
flash_two_factor_create_notice = Two-factor authentication enabled.
flash_two_factor_create_alert = Invalid code. Please try again.
flash_two_factor_destroy_notice = Two-factor authentication disabled.
flash_two_factor_destroy_alert = Invalid code. 2FA not disabled.
flash_two_factor_current_password_required = Current password is required.
flash_two_factor_sessions_create_rate_limit = Too many attempts. Try again later.
flash_two_factor_sessions_create_alert = Invalid code. Please try again.
flash_two_factor_sessions_login_required = Please log in first.
flash_profiles_update_notice = Profile updated.
flash_profiles_destroy_notice = Your account has been deleted.
flash_profiles_destroy_sole_admin = Cannot delete the only admin account.
flash_profiles_current_password_required = Current password is required.
flash_uploads_destroy_notice = File deleted.
flash_admin_users_update_notice = User updated.
flash_admin_users_update_last_admin_role = Cannot remove admin role from the last admin.
flash_admin_users_destroy_notice = User deleted.
flash_admin_users_destroy_last_admin = Cannot delete the last admin.
flash_admin_users_ban_notice = User banned.
flash_admin_users_ban_last_admin = Cannot ban the last admin.
flash_admin_users_unban_notice = User unbanned.
flash_admin_invitations_create_notice = Invitation created!
flash_admin_invitations_destroy_notice = Invitation revoked.
flash_admin_shared_files_destroy_notice = File deleted.
flash_admin_allowed_mime_types_create_notice = MIME type added.
flash_admin_allowed_mime_types_destroy_notice = MIME type removed.
flash_webauthn_credentials_current_password_required = Current password is required.
flash_webauthn_credentials_destroy_notice = Passkey removed.
flash_webauthn_sessions_create_account_suspended = Account suspended.
flash_webauthn_sessions_create_invalid_credential = Unable to authenticate with this passkey.

# activerecord.errors.models
activerecord_errors_models_user_attributes_terms_accepted_accepted = must be accepted
activerecord_errors_models_shared_file_attributes_content_type_file_type_not_allowed = { $mime } is not an allowed file type
activerecord_errors_models_shared_file_attributes_file_file_must_be_attached = must be attached
activerecord_errors_models_shared_file_attributes_base_quota_exceeded = Upload would exceed your storage quota ({ $quota } limit)
activerecord_errors_models_shared_file_attributes_base_file_limit_exceeded = Upload would exceed your active file limit

# passwords_mailer.reset
passwords_mailer_reset_subject = Reset your password
passwords_mailer_reset_body_html = You can reset your password on { $link }. This link will expire in { $expiry }.
passwords_mailer_reset_body_text =
    You can reset your password on { $url }

    This link will expire in { $expiry }.
passwords_mailer_reset_link_text = this password reset page

# js
js_copied = Copied!
js_passkey_name_prompt = Give this passkey a name:
js_passkey_default_name = My Passkey
js_passkey_register_failed = Failed to register passkey:{" "}
js_passkey_auth_failed = Authentication failed:{" "}
js_unknown_error = Unknown error

# Built-in ActiveRecord full_messages equivalents for model validations
validation_email_blank = Email address can't be blank
validation_email_invalid = Email address is invalid
validation_email_taken = Email address has already been taken
validation_password_blank = Password can't be blank
validation_password_too_short = Password is too short (minimum is 12 characters)
validation_password_too_long = Password is too long (maximum is 72 bytes)
validation_password_confirmation = Password confirmation doesn't match Password
validation_terms_accepted = Terms accepted must be accepted
validation_role_invalid = Role is not included in the list
validation_mime_type_blank = Mime type can't be blank
validation_mime_type_taken = Mime type has already been taken
validation_max_downloads_range = Max downloads must be in 1..10
validation_ttl_hours_range = Ttl hours must be in 1..24
validation_file_size_positive = File size must be greater than 0
validation_file_size_too_large = File size must be less than or equal to { $max }
validation_original_filename_blank = Original filename can't be blank
validation_original_filename_too_long = Original filename is too long (maximum is 255 characters)
validation_content_type_not_allowed = Content type { $mime } is not an allowed file type
validation_file_must_be_attached = File must be attached
validation_max_downloads_blank = Max downloads can't be blank
validation_max_downloads_not_a_number = Max downloads is not a number
validation_ttl_hours_blank = Ttl hours can't be blank
validation_ttl_hours_not_a_number = Ttl hours is not a number
validation_content_type_blank = Content type can't be blank
validation_file_size_blank = File size can't be blank
validation_file_size_not_a_number = File size is not a number
