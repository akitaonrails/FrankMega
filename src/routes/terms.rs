use topcoat::{
    Result as TopcoatResult,
    context::Cx,
    l10n::locale,
    router::{StatusCode, response::Response, route},
    view::{View, component, view},
};

use crate::{
    i18n::t,
    ui::{app_shell, render_html_response},
};

#[route(GET "/terms")]
pub async fn terms_show(cx: &Cx) -> TopcoatResult<Response> {
    let is_pt_br = locale(cx).id().to_string().eq_ignore_ascii_case("pt-br");

    render_html_response(
        cx,
        StatusCode::OK,
        view! { app_shell(terms_content(is_pt_br: is_pt_br)) },
    )
    .await
}

#[component]
async fn terms_content(cx: &Cx, is_pt_br: bool) -> TopcoatResult<impl View> {
    let _ = cx;
    let updated_date = if is_pt_br {
        "21 de fevereiro de 2026"
    } else {
        "February 21, 2026"
    };

    Ok(view! {
        <div class="max-w-4xl mx-auto py-8 px-4">
            <div class="bg-white dark:bg-dark-surface rounded-2xl shadow-xl p-8">
                <h1 class="text-3xl font-bold text-primary mb-2">
                    (t!(terms_show_heading))
                </h1>
                <p class="text-sm text-gray-500 dark:text-gray-400 mb-8">
                    (t!(terms_show_last_updated, date: updated_date))
                </p>

                if is_pt_br {
                    <div
                        class="prose dark:prose-invert max-w-none space-y-6 text-gray-700 dark:text-gray-300"
                    >
                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "1. Aceita\u{00e7}\u{00e3}o dos Termos"
                            </h2>
                            <p>
                                "Ao criar uma conta nesta inst\u{00e2}ncia do FrankMega, voc\u{00ea} concorda em estar vinculado a estes Termos de Servi\u{00e7}o. Se voc\u{00ea} n\u{00e3}o concorda com estes termos, n\u{00e3}o crie uma conta nem utilize este servi\u{00e7}o."
                            </p>
                        </section>

                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "2. Descri\u{00e7}\u{00e3}o do Servi\u{00e7}o"
                            </h2>
                            <p>
                                "FrankMega \u{00e9} um servi\u{00e7}o auto-hospedado de compartilhamento de arquivos. Ele permite que usu\u{00e1}rios registrados fa\u{00e7}am upload de arquivos e gerem links compartilh\u{00e1}veis com tempo e n\u{00fa}mero de downloads limitados. Este servi\u{00e7}o "
                                <strong>"n\u{00e3}o"</strong>
                                " \u{00e9} uma plataforma de armazenamento em nuvem, solu\u{00e7}\u{00e3}o de backup ou rede de distribui\u{00e7}\u{00e3}o de conte\u{00fa}do. Os arquivos s\u{00e3}o armazenados temporariamente e est\u{00e3}o sujeitos a exclus\u{00e3}o autom\u{00e1}tica."
                            </p>
                        </section>

                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "3. Responsabilidade pelo Conte\u{00fa}do"
                            </h2>
                            <p>
                                "Voc\u{00ea} \u{00e9} o \u{00fa}nico respons\u{00e1}vel pelo conte\u{00fa}do que envia. Voc\u{00ea} n\u{00e3}o deve enviar arquivos que:"
                            </p>
                            <ul class="list-disc pl-6 space-y-1 mt-2">
                                <li>"Violem leis ou regulamentos aplic\u{00e1}veis"</li>
                                <li>
                                    "Infrinjam direitos de propriedade intelectual de terceiros"
                                </li>
                                <li>
                                    "Contenham malware, v\u{00ed}rus ou outros softwares prejudiciais"
                                </li>
                                <li>
                                    "Contenham material ilegal, abusivo ou objet\u{00e1}vel"
                                </li>
                            </ul>
                            <p class="mt-2">
                                "O operador do servi\u{00e7}o se reserva o direito de remover qualquer conte\u{00fa}do a qualquer momento sem aviso pr\u{00e9}vio."
                            </p>
                        </section>

                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "4. Sem Garantia de Backup"
                            </h2>
                            <p>
                                "Os arquivos s\u{00e3}o armazenados com base no melhor esfor\u{00e7}o. Uma vez que um arquivo expira (ao atingir seu limite de tempo ou n\u{00fa}mero m\u{00e1}ximo de downloads), ele \u{00e9} permanentemente exclu\u{00ed}do do sistema. Nenhum backup \u{00e9} mantido ap\u{00f3}s o per\u{00ed}odo de expira\u{00e7}\u{00e3}o. Voc\u{00ea} \u{00e9} respons\u{00e1}vel por manter suas pr\u{00f3}prias c\u{00f3}pias de quaisquer arquivos que enviar."
                            </p>
                        </section>

                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "5. Exclus\u{00e3}o Permanente"
                            </h2>
                            <p>
                                "Quando um arquivo \u{00e9} exclu\u{00ed}do (seja por expira\u{00e7}\u{00e3}o, exclus\u{00e3}o manual ou a\u{00e7}\u{00e3}o administrativa), ele \u{00e9} permanentemente removido do disco. N\u{00e3}o existe mecanismo de recupera\u{00e7}\u{00e3}o. O operador do servi\u{00e7}o n\u{00e3}o \u{00e9} respons\u{00e1}vel por qualquer perda de dados resultante da exclus\u{00e3}o de arquivos."
                            </p>
                        </section>

                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "6. Limita\u{00e7}\u{00e3}o de Responsabilidade"
                            </h2>
                            <p>
                                "Este servi\u{00e7}o \u{00e9} fornecido "
                                <strong>"\"como est\u{00e1}\""</strong>
                                " sem garantias de qualquer tipo, expressas ou impl\u{00ed}citas. O operador do servi\u{00e7}o n\u{00e3}o ser\u{00e1} respons\u{00e1}vel por quaisquer danos decorrentes do uso ou da impossibilidade de uso deste servi\u{00e7}o, incluindo, mas n\u{00e3}o se limitando a, perda de dados, interrup\u{00e7}\u{00f5}es de servi\u{00e7}o ou acesso n\u{00e3}o autorizado aos seus arquivos."
                            </p>
                        </section>

                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "7. Indeniza\u{00e7}\u{00e3}o"
                            </h2>
                            <p>
                                "Voc\u{00ea} concorda em indenizar e isentar o operador do servi\u{00e7}o de quaisquer reivindica\u{00e7}\u{00f5}es, danos, perdas ou despesas (incluindo honor\u{00e1}rios advocat\u{00ed}cios) decorrentes do seu uso do servi\u{00e7}o ou viola\u{00e7}\u{00e3}o destes termos."
                            </p>
                        </section>

                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "8. Altera\u{00e7}\u{00f5}es no Servi\u{00e7}o"
                            </h2>
                            <p>
                                "O operador do servi\u{00e7}o se reserva o direito de modificar, suspender ou descontinuar este servi\u{00e7}o a qualquer momento sem aviso pr\u{00e9}vio. Estes Termos de Servi\u{00e7}o podem ser atualizados a qualquer momento, e o uso continuado do servi\u{00e7}o constitui aceita\u{00e7}\u{00e3}o de quaisquer altera\u{00e7}\u{00f5}es."
                            </p>
                        </section>

                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "9. Licen\u{00e7}a do Software"
                            </h2>
                            <p>
                                "FrankMega \u{00e9} software livre licenciado sob a "
                                <strong>
                                    "GNU Affero General Public License v3.0 (AGPL-3.0)"
                                </strong>
                                ". Voc\u{00ea} pode redistribu\u{00ed}-lo e/ou modific\u{00e1}-lo sob os termos da AGPL conforme publicada pela Free Software Foundation. O c\u{00f3}digo-fonte est\u{00e1} dispon\u{00ed}vel de acordo com os termos da licen\u{00e7}a."
                            </p>
                        </section>
                    </div>
                } else {
                    <div
                        class="prose dark:prose-invert max-w-none space-y-6 text-gray-700 dark:text-gray-300"
                    >
                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "1. Acceptance of Terms"
                            </h2>
                            <p>
                                "By creating an account on this FrankMega instance, you agree to be bound by these Terms of Service. If you do not agree to these terms, do not create an account or use this service."
                            </p>
                        </section>

                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "2. Service Description"
                            </h2>
                            <p>
                                "FrankMega is a self-hosted file sharing service. It allows registered users to upload files and generate time-limited, download-limited shareable links. This service is "
                                <strong>"not"</strong>
                                " a cloud storage platform, backup solution, or content delivery network. Files are stored temporarily and are subject to automatic deletion."
                            </p>
                        </section>

                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "3. User Content Responsibility"
                            </h2>
                            <p>
                                "You are solely responsible for the content you upload. You must not upload files that:"
                            </p>
                            <ul class="list-disc pl-6 space-y-1 mt-2">
                                <li>"Violate any applicable laws or regulations"</li>
                                <li>
                                    "Infringe on third-party intellectual property rights"
                                </li>
                                <li>
                                    "Contain malware, viruses, or other harmful software"
                                </li>
                                <li>
                                    "Contain illegal, abusive, or objectionable material"
                                </li>
                            </ul>
                            <p class="mt-2">
                                "The service operator reserves the right to remove any content at any time without notice."
                            </p>
                        </section>

                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "4. No Backup Guarantee"
                            </h2>
                            <p>
                                "Files are stored on a best-effort basis. Once a file expires (by reaching its time limit or maximum download count), it is permanently deleted from the system. No backups are maintained past the expiration period. You are responsible for keeping your own copies of any files you upload."
                            </p>
                        </section>

                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "5. Permanent Deletion"
                            </h2>
                            <p>
                                "When a file is deleted (whether by expiration, manual deletion, or administrative action), it is permanently removed from disk. There is no recovery mechanism. The service operator is not liable for any data loss resulting from file deletion."
                            </p>
                        </section>

                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "6. Limitation of Liability"
                            </h2>
                            <p>
                                "This service is provided "
                                <strong>"\"as is\""</strong>
                                " without warranties of any kind, express or implied. The service operator shall not be liable for any damages arising from the use or inability to use this service, including but not limited to data loss, service interruptions, or unauthorized access to your files."
                            </p>
                        </section>

                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "7. Indemnification"
                            </h2>
                            <p>
                                "You agree to indemnify and hold harmless the service operator from any claims, damages, losses, or expenses (including legal fees) arising from your use of the service or violation of these terms."
                            </p>
                        </section>

                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "8. Service Changes"
                            </h2>
                            <p>
                                "The service operator reserves the right to modify, suspend, or discontinue this service at any time without notice. These Terms of Service may be updated at any time, and continued use of the service constitutes acceptance of any changes."
                            </p>
                        </section>

                        <section>
                            <h2
                                class="text-xl font-semibold text-gray-900 dark:text-white mb-3"
                            >
                                "9. Software License"
                            </h2>
                            <p>
                                "FrankMega is free software licensed under the "
                                <strong>
                                    "GNU Affero General Public License v3.0 (AGPL-3.0)"
                                </strong>
                                ". You can redistribute it and/or modify it under the terms of the AGPL as published by the Free Software Foundation. The source code is available in accordance with the license terms."
                            </p>
                        </section>
                    </div>
                }
            </div>
        </div>
    })
}
