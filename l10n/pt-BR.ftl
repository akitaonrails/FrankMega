# FrankMega Brazilian Portuguese (pt-BR) Fluent Translations
# 1:1 port of config/locales/pt-BR.yml + ActiveRecord model validation messages

app_name = FrankMega

# shared.navbar
shared_navbar_admin = Admin
shared_navbar_profile = Perfil
shared_navbar_terms = Termos de Serviço
shared_navbar_log_out = Sair

# shared.form_errors
shared_form_errors_heading =
    { $count ->
        [1] 1 erro impediu o salvamento:
       *[other] { $count } erros impediram o salvamento:
    }

# shared.download_toast
shared_download_toast_file_downloaded = Arquivo baixado

# shared.status
shared_status_active = Ativo
shared_status_inactive = Inativo
shared_status_expired = Expirado
shared_status_exhausted = Esgotado
shared_status_enabled = Ativado
shared_status_disabled = Desativado
shared_status_banned = Banido
shared_status_pending = pendente
shared_status_used = usado

# shared.actions
shared_actions_edit = Editar
shared_actions_delete = Excluir
shared_actions_cancel = Cancelar
shared_actions_update = Atualizar
shared_actions_back = Voltar
shared_actions_create = Criar
shared_actions_remove = Remover
shared_actions_view = Ver
shared_actions_copy = Copiar
shared_actions_download = Baixar

# shared.confirm
shared_confirm_delete_file = Excluir este arquivo?
shared_confirm_delete_account = Tem certeza que deseja excluir permanentemente sua conta? Todos os seus arquivos e dados serão destruídos. Esta ação não pode ser desfeita.
shared_confirm_revoke_invitation = Revogar este convite?
shared_confirm_remove_passkey = Remover esta passkey?
shared_confirm_disable_2fa = Tem certeza que deseja desativar o 2FA?
shared_confirm_ban_user = Banir este usuário? As sessões serão encerradas.
shared_confirm_reset_password = Redefinir a senha deste usuário?
shared_confirm_remove_mime_type = Remover este tipo MIME?

# shared.storage
shared_storage_label = Armazenamento
shared_storage_used = { $used } / { $total } utilizado
shared_storage_almost_full = Armazenamento quase cheio. Exclua arquivos para liberar espaço.

# setup.new
setup_new_heading = Crie sua conta de administrador
setup_new_token = Token de configuração
setup_new_submit = Criar Conta Admin

# sessions.new
sessions_new_heading = Entre na sua conta
sessions_new_submit = Entrar
sessions_new_forgot_password = Esqueceu a senha?
sessions_new_passkey_button = Entrar com Passkey

# registrations.new
registrations_new_heading = Crie sua conta
registrations_new_agree_to = Eu concordo com os
registrations_new_terms_of_service = Termos de Serviço
registrations_new_submit = Criar Conta
registrations_new_already_have_account = Já tem uma conta?
registrations_new_sign_in = Entrar

# passwords.new
passwords_new_heading = Redefinir Senha
passwords_new_subtitle = Informe seu e-mail para receber instruções de redefinição
passwords_new_submit = Enviar Link de Redefinição
passwords_new_back_to_sign_in = Voltar ao login

# passwords.edit
passwords_edit_heading = Definir Nova Senha
passwords_edit_subtitle = Digite sua nova senha
passwords_edit_new_password = Nova Senha
passwords_edit_submit = Redefinir Senha

# two_factor.new
two_factor_new_heading = Ativar Autenticação de Dois Fatores
two_factor_new_instructions = Escaneie este QR code com seu aplicativo autenticador (Google Authenticator, Authy, etc.)
two_factor_new_verification_code = Código de Verificação
two_factor_new_code_hint = Digite o código de 6 dígitos do seu aplicativo autenticador para confirmar
two_factor_new_submit = Ativar 2FA

# two_factor_sessions.new
two_factor_sessions_new_heading = Autenticação de Dois Fatores
two_factor_sessions_new_subtitle = Digite o código do seu aplicativo autenticador
two_factor_sessions_new_label = Código de Autenticação
two_factor_sessions_new_submit = Verificar

# profiles.show
profiles_show_heading = Perfil
profiles_show_change_password = Alterar Senha
profiles_show_current_password = Senha Atual
profiles_show_new_password = Nova Senha
profiles_show_update_password = Atualizar Senha
profiles_show_two_factor_auth = Autenticação de Dois Fatores
profiles_show_enter_code_to_disable = Digite o código para desativar
profiles_show_disable_2fa = Desativar 2FA
profiles_show_two_factor_description = Adicione uma camada extra de segurança à sua conta.
profiles_show_enable_2fa = Ativar 2FA
profiles_show_passkeys = Passkeys
profiles_show_add_passkey = Adicionar Passkey
profiles_show_passkey_password_hint = Sua senha atual é obrigatória para gerenciar passkeys.
profiles_show_added_ago = Adicionada há { $time }
profiles_show_no_passkeys = Nenhuma passkey registrada. Adicione uma para login sem senha.
profiles_show_active_sessions = Sessões Ativas
profiles_show_current_session = (atual)
profiles_show_delete_account = Excluir Conta
profiles_show_delete_account_warning = Exclua permanentemente sua conta e todos os dados associados, incluindo arquivos enviados, sessões e passkeys. Esta ação não pode ser desfeita.
profiles_show_delete_account_button = Excluir Minha Conta

# uploads.new
uploads_new_heading = Enviar Arquivo
uploads_new_drag_drop = Arraste e solte seu arquivo aqui, ou
uploads_new_max_file_size = Tamanho máximo: { $size }
uploads_new_max_downloads = Downloads Máximos
uploads_new_ttl_hours = Expira Após (horas)
uploads_new_submit = Enviar e Compartilhar
uploads_new_active_files = Arquivos Ativos
uploads_new_expired_exhausted = Expirados / Esgotados
uploads_new_progress_idle = Pronto
uploads_new_progress_preparing = Preparando envio...
uploads_new_progress_uploading = Enviando
uploads_new_progress_processing = Processando arquivo...
uploads_new_error_too_large = O arquivo excede o tamanho máximo de { $size }.
uploads_new_error_quota_exceeded = O arquivo excede sua cota de armazenamento restante.
uploads_new_error_invalid_filename = O nome do arquivo contém caracteres inválidos ou é muito longo.

# uploads.chunked.errors
uploads_chunked_errors_empty_file = O arquivo está vazio.
uploads_chunked_errors_too_large = O arquivo excede o tamanho máximo de { $size }.
uploads_chunked_errors_quota_exceeded = O arquivo excede sua cota de armazenamento restante.
uploads_chunked_errors_invalid_size = Tamanho de arquivo inválido.
uploads_chunked_errors_invalid_upload = Envio inválido.
uploads_chunked_errors_not_found = A sessão de envio não foi encontrada ou expirou.
uploads_chunked_errors_invalid_chunk = Parte de envio inválida.
uploads_chunked_errors_missing_chunk = A parte do envio está ausente.
uploads_chunked_errors_chunk_too_large = A parte do envio é grande demais.
uploads_chunked_errors_chunk_size_mismatch = O tamanho da parte do envio não corresponde ao tamanho esperado.
uploads_chunked_errors_too_many_pending = Há muitos envios pendentes.
uploads_chunked_errors_pending_quota_exceeded = Os envios pendentes excedem sua cota de armazenamento restante.
uploads_chunked_errors_incomplete = O envio está incompleto ({ $count } partes ausentes).
uploads_chunked_errors_size_mismatch = As partes enviadas não correspondem ao tamanho esperado do arquivo.

# uploads.show
uploads_show_heading = Arquivo Enviado!
uploads_show_filename = Nome do Arquivo
uploads_show_size = Tamanho
uploads_show_downloads = Downloads
uploads_show_expires = Expira
uploads_show_share_link = Link de Compartilhamento
uploads_show_qr_code = QR Code
uploads_show_back_to_home = Voltar ao Início

# uploads.shared_file
uploads_shared_file_downloads = downloads

# terms.show
terms_show_heading = Termos de Serviço
terms_show_last_updated = Última atualização: { $date }

# downloads.expired
downloads_expired_heading = Link Expirado
downloads_expired_message = Este link de download não está mais disponível. Ele pode ter expirado ou atingido o limite de downloads.

# downloads.not_found
downloads_not_found_heading = Link Não Encontrado
downloads_not_found_message = Este link de download não existe. Verifique a URL e tente novamente.

# downloads.show
downloads_show_size = Tamanho
downloads_show_downloads_remaining = Downloads restantes
downloads_show_download = Baixar
downloads_show_expiry_note = Este link expirará automaticamente.
downloads_show_video_not_supported = Seu navegador não suporta reprodução de vídeo.
downloads_show_audio_not_supported = Seu navegador não suporta reprodução de áudio.

# dashboard.index
dashboard_index_heading = Painel
dashboard_index_upload_file = Enviar Arquivo
dashboard_index_no_files = Nenhum arquivo enviado ainda.
dashboard_index_upload_first = Envie seu primeiro arquivo
dashboard_index_active_files = Arquivos Ativos
dashboard_index_expired_exhausted = Expirados / Esgotados

# admin.nav
admin_nav_users = Usuários
admin_nav_invitations = Convites
admin_nav_files = Arquivos
admin_nav_mime_types = Tipos MIME

# admin.users.index
admin_users_index_heading = Usuários
admin_users_index_email = E-mail
admin_users_index_role = Papel
admin_users_index_status = Status
admin_users_index_usage = Uso
admin_users_index_created = Criado em
admin_users_index_actions = Ações

# admin.users.show
admin_users_show_heading = Detalhes do Usuário
admin_users_show_role = Papel
admin_users_show_status = Status
admin_users_show_two_factor = 2FA
admin_users_show_files = Arquivos
admin_users_show_storage = Armazenamento
admin_users_show_custom_quota = (personalizado)
admin_users_show_ban = Banir
admin_users_show_unban = Desbanir
admin_users_show_reset_password = Redefinir Senha
admin_users_show_temp_password_heading = Senha temporária (exibida apenas uma vez):
admin_users_show_temp_password_warning = Copie esta senha agora. Ela não será exibida novamente.

# admin.users.edit
admin_users_edit_heading = Editar Usuário
admin_users_edit_disk_quota_label = Cota de Disco (GB)
admin_users_edit_disk_quota_hint = Deixe em branco para usar o padrão do sistema

# admin.invitations.index
admin_invitations_index_heading = Convites
admin_invitations_index_create_invitation = Criar Convite
admin_invitations_index_code = Código
admin_invitations_index_used_by = Usado Por
admin_invitations_index_status = Status
admin_invitations_index_expires = Expira
admin_invitations_index_actions = Ações
admin_invitations_index_revoke = Revogar

# admin.invitations.new
admin_invitations_new_heading = Criar Convite
admin_invitations_new_expires_at = Expira Em

# admin.shared_files.index
admin_shared_files_index_heading = Todos os Arquivos Compartilhados
admin_shared_files_index_file = Arquivo
admin_shared_files_index_user = Usuário
admin_shared_files_index_downloads = Downloads
admin_shared_files_index_status = Status
admin_shared_files_index_actions = Ações

# admin.shared_files.show
admin_shared_files_show_heading = Detalhes do Arquivo Compartilhado
admin_shared_files_show_filename = Nome do Arquivo
admin_shared_files_show_uploaded_by = Enviado por
admin_shared_files_show_content_type = Tipo de Conteúdo
admin_shared_files_show_file_size = Tamanho do Arquivo
admin_shared_files_show_downloads = Downloads
admin_shared_files_show_expires_at = Expira Em
admin_shared_files_show_status = Status
admin_shared_files_show_download_hash = Hash de Download
admin_shared_files_show_back_to_files = Voltar aos Arquivos

# admin.allowed_mime_types.index
admin_allowed_mime_types_index_heading = Tipos MIME Permitidos
admin_allowed_mime_types_index_add_type = Adicionar Tipo
admin_allowed_mime_types_index_mime_type = Tipo MIME
admin_allowed_mime_types_index_description = Descrição
admin_allowed_mime_types_index_status = Status
admin_allowed_mime_types_index_actions = Ações

# admin.allowed_mime_types.new
admin_allowed_mime_types_new_heading = Adicionar Tipo MIME
admin_allowed_mime_types_new_mime_type_placeholder = ex: application/pdf
admin_allowed_mime_types_new_description_placeholder = ex: Documento PDF
admin_allowed_mime_types_new_enabled = Ativado
admin_allowed_mime_types_new_submit = Adicionar

# flash
flash_setup_create_notice = Conta de administrador criada. Bem-vindo ao FrankMega!
flash_setup_create_token_required = A configuração está desativada até que SETUP_TOKEN seja configurado e informado.
flash_sessions_create_rate_limit = Tente novamente mais tarde.
flash_sessions_create_invalid_credentials = Tente outro endereço de e-mail ou senha.
flash_sessions_create_account_suspended = Sua conta foi suspensa.
flash_registrations_create_notice = Conta criada com sucesso.
flash_registrations_create_invalid_invitation = Convite inválido ou expirado.
flash_passwords_create_rate_limit = Tente novamente mais tarde.
flash_passwords_create_notice = Instruções de redefinição de senha enviadas (se existir usuário com esse e-mail).
flash_passwords_update_notice = Senha redefinida com sucesso.
flash_passwords_update_alert = As senhas não coincidem.
flash_passwords_invalid_token = Link de redefinição de senha inválido ou expirado.
flash_two_factor_create_notice = Autenticação de dois fatores ativada.
flash_two_factor_create_alert = Código inválido. Tente novamente.
flash_two_factor_destroy_notice = Autenticação de dois fatores desativada.
flash_two_factor_destroy_alert = Código inválido. 2FA não desativado.
flash_two_factor_current_password_required = A senha atual é obrigatória.
flash_two_factor_sessions_create_rate_limit = Muitas tentativas. Tente novamente mais tarde.
flash_two_factor_sessions_create_alert = Código inválido. Tente novamente.
flash_two_factor_sessions_login_required = Faça login primeiro.
flash_profiles_update_notice = Perfil atualizado.
flash_profiles_destroy_notice = Sua conta foi excluída.
flash_profiles_destroy_sole_admin = Não é possível excluir a única conta de administrador.
flash_profiles_current_password_required = A senha atual é obrigatória.
flash_uploads_destroy_notice = Arquivo excluído.
flash_admin_users_update_notice = Usuário atualizado.
flash_admin_users_update_last_admin_role = Não é possível remover o papel de admin do último administrador.
flash_admin_users_destroy_notice = Usuário excluído.
flash_admin_users_destroy_last_admin = Não é possível excluir o último administrador.
flash_admin_users_ban_notice = Usuário banido.
flash_admin_users_ban_last_admin = Não é possível banir o último administrador.
flash_admin_users_unban_notice = Usuário desbanido.
flash_admin_invitations_create_notice = Convite criado!
flash_admin_invitations_destroy_notice = Convite revogado.
flash_admin_shared_files_destroy_notice = Arquivo excluído.
flash_admin_allowed_mime_types_create_notice = Tipo MIME adicionado.
flash_admin_allowed_mime_types_destroy_notice = Tipo MIME removido.
flash_webauthn_credentials_current_password_required = A senha atual é obrigatória.
flash_webauthn_credentials_destroy_notice = Passkey removida.
flash_webauthn_sessions_create_account_suspended = Conta suspensa.
flash_webauthn_sessions_create_invalid_credential = Não foi possível autenticar com esta passkey.

# activerecord.errors.models
activerecord_errors_models_user_attributes_terms_accepted_accepted = deve ser aceito
activerecord_errors_models_shared_file_attributes_content_type_file_type_not_allowed = { $mime } não é um tipo de arquivo permitido
activerecord_errors_models_shared_file_attributes_file_file_must_be_attached = deve ser anexado
activerecord_errors_models_shared_file_attributes_base_quota_exceeded = O envio excederia sua cota de armazenamento (limite de { $quota })
activerecord_errors_models_shared_file_attributes_base_file_limit_exceeded = O envio excederia seu limite de arquivos ativos

# passwords_mailer.reset
passwords_mailer_reset_subject = Redefinir sua senha
passwords_mailer_reset_body_html = Você pode redefinir sua senha em { $link }. Este link expirará em { $expiry }.
passwords_mailer_reset_body_text =
    Você pode redefinir sua senha em { $url }

    Este link expirará em { $expiry }.
passwords_mailer_reset_link_text = esta página de redefinição de senha

# js
js_copied = Copiado!
js_passkey_name_prompt = Dê um nome para esta passkey:
js_passkey_default_name = Minha Passkey
js_passkey_register_failed = Falha ao registrar passkey:{" "}
js_passkey_auth_failed = Falha na autenticação:{" "}
js_unknown_error = Erro desconhecido

# Built-in ActiveRecord full_messages equivalents for model validations
validation_email_blank = Endereço de e-mail não pode ficar em branco
validation_email_invalid = Endereço de e-mail não é válido
validation_email_taken = Endereço de e-mail já está em uso
validation_password_blank = Senha não pode ficar em branco
validation_password_too_short = Senha é muito curta (mínimo: 12 caracteres)
validation_password_too_long = Senha é muito longa (máximo: 72 bytes)
validation_password_confirmation = Confirmação de senha não confere com Senha
validation_terms_accepted = Termos de uso deve ser aceito
validation_role_invalid = Papel não está incluído na lista
validation_mime_type_blank = Tipo MIME não pode ficar em branco
validation_mime_type_taken = Tipo MIME já está em uso
validation_max_downloads_range = Downloads máximos deve estar entre 1 e 10
validation_ttl_hours_range = Horas de validade deve estar entre 1 e 24
validation_file_size_positive = Tamanho do arquivo deve ser maior que 0
validation_file_size_too_large = Tamanho do arquivo deve ser menor ou igual a { $max }
validation_original_filename_blank = Nome do arquivo não pode ficar em branco
validation_original_filename_too_long = Nome do arquivo é muito longo (máximo: 255 caracteres)
validation_content_type_not_allowed = Tipo de conteúdo { $mime } não é um tipo de arquivo permitido
validation_file_must_be_attached = Arquivo deve ser anexado
validation_max_downloads_blank = Downloads máximos não pode ficar em branco
validation_max_downloads_not_a_number = Downloads máximos não é um número
validation_ttl_hours_blank = Horas de validade não pode ficar em branco
validation_ttl_hours_not_a_number = Horas de validade não é um número
validation_content_type_blank = Tipo de conteúdo não pode ficar em branco
validation_file_size_blank = Tamanho do arquivo não pode ficar em branco
validation_file_size_not_a_number = Tamanho do arquivo não é um número
