{{- define "leasegate.name" -}}{{ .Release.Name }}{{- end }}

{{- define "leasegate.labels" -}}
app.kubernetes.io/name: leasegate
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end }}

{{- define "leasegate.selector" -}}
app.kubernetes.io/name: leasegate
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/* backend image: the per-mode digest (image.embedded.digest / image.headless.digest) wins; otherwise <tag|appVersion>-<embedded|headless> */}}
{{- define "leasegate.image" -}}
{{- $mode := ternary "embedded" "headless" (eq .Values.frontend.mode "embedded") -}}
{{- $digest := (index .Values.image $mode).digest -}}
{{- if $digest -}}
{{ .Values.image.repository }}@{{ $digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}-{{ $mode }}
{{- end -}}
{{- end }}

{{- define "leasegate.webImage" -}}
{{- if .Values.web.image.digest -}}
{{ .Values.web.image.repository }}@{{ .Values.web.image.digest }}
{{- else -}}
{{ .Values.web.image.repository }}:{{ .Values.web.image.tag | default .Chart.AppVersion }}
{{- end -}}
{{- end }}

{{- define "leasegate.podSecurity" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end }}

{{- define "leasegate.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end }}

{{/* Environment shared by api, worker and migrate (config contract: internal/config). Values only reference Secrets. */}}
{{- define "leasegate.env" -}}
{{- $reserved := list "LEASEGATE_EMAIL_ENABLED" "LEASEGATE_EMAIL_SMTP_ADDR" "LEASEGATE_EMAIL_FROM" "LEASEGATE_EMAIL_USERNAME" "LEASEGATE_EMAIL_PASSWORD" "LEASEGATE_EMAIL_START_TLS" "LEASEGATE_SLACK_ENABLED" "LEASEGATE_SLACK_SIGNING_SECRET" "LEASEGATE_SLACK_BOT_TOKEN" "LEASEGATE_SLACK_ENDPOINT" "LEASEGATE_JIRA_ENABLED" "LEASEGATE_JIRA_WEBHOOK_SECRET" "LEASEGATE_JIRA_BASE_URL" "LEASEGATE_JIRA_API_USER" "LEASEGATE_JIRA_API_TOKEN" "LEASEGATE_JIRA_CATALOG_FIELD" "LEASEGATE_JIRA_DURATION_FIELD" "LEASEGATE_JIRA_REASON_FIELD" "LEASEGATE_JIRA_PROJECT_KEY" "LEASEGATE_JIRA_STATUS_TRACKING" "LEASEGATE_ENV" "LEASEGATE_PROVIDERS_MODE" "LEASEGATE_DATABASE_URL" "LEASEGATE_PUBLIC_URL" "LEASEGATE_OIDC_ISSUER" "LEASEGATE_OIDC_CLIENT_ID" "LEASEGATE_OIDC_CLIENT_SECRET" "LEASEGATE_OIDC_REDIRECT_URL" "LEASEGATE_METRICS_ADDR" "LEASEGATE_LOG_LEVEL" "LEASEGATE_SESSION_INSECURE_DEV_COOKIES" "LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY" "LEASEGATE_DIRECTORY_MODE" "LEASEGATE_DIRECTORY_STATIC_FILE" "LEASEGATE_DIRECTORY_SERVICE_ACCOUNT_FILE" "LEASEGATE_DIRECTORY_ADMIN_SUBJECT" "LEASEGATE_DIRECTORY_BASE_URL" "LEASEGATE_HTTP_ADDR" "LEASEGATE_SHUTDOWN_TIMEOUT" "LEASEGATE_PROVIDERS_MOCK_STATE_PATH" "LEASEGATE_PROVIDERS_AWS_ENABLED" "LEASEGATE_PROVIDERS_AWS_ACCOUNT_ID" "LEASEGATE_PROVIDERS_AWS_REGION" "LEASEGATE_PROVIDERS_AWS_ENDPOINT" "LEASEGATE_PROVIDERS_AWS_ALLOW_CUSTOM_ENDPOINT" "LEASEGATE_PROVIDERS_EKS_ENABLED" "LEASEGATE_PROVIDERS_EKS_ACCOUNT_ID" "LEASEGATE_PROVIDERS_EKS_REGIONS" "LEASEGATE_PROVIDERS_EKS_ENDPOINT" "LEASEGATE_PROVIDERS_GITHUB_ENABLED" "LEASEGATE_PROVIDERS_GITHUB_APP_ID" "LEASEGATE_PROVIDERS_GITHUB_PRIVATE_KEY" "LEASEGATE_PROVIDERS_GITHUB_ENDPOINT" "LEASEGATE_GITHUB_LINK_CLIENT_ID" "LEASEGATE_GITHUB_LINK_CLIENT_SECRET" "LEASEGATE_GITHUB_LINK_AUTH_ENDPOINT" "LEASEGATE_GITHUB_LINK_ENDPOINT" "LEASEGATE_AUTH_ALLOWED_DOMAINS" "LEASEGATE_AUTH_ALLOWED_CONNECTORS" "LEASEGATE_AUTH_ALLOWED_USERS" "LEASEGATE_AUTH_ALLOWED_GROUPS" "LEASEGATE_AUTH_ADMIN_USERS" "LEASEGATE_AUTH_ADMIN_GROUPS" "LEASEGATE_AUTH_APPROVER_USERS" "LEASEGATE_AUTH_APPROVER_GROUPS" "LEASEGATE_AUTH_AUDITOR_USERS" "LEASEGATE_AUTH_AUDITOR_GROUPS" "LEASEGATE_AUTH_SELF_APPROVE_USERS" "LEASEGATE_AUTH_ALLOW_ANY_DOMAIN_USER" -}}
{{- /* NAME_FILE would also override a reserved NAME (config reads both), so reserve the _FILE form too. */ -}}
{{- if and (eq .Values.env "production") (eq .Values.directory.mode "static") }}{{ fail "directory.mode=static is not allowed with env=production" }}{{ end }}
- name: LEASEGATE_ENV
  value: {{ .Values.env | quote }}
- name: LEASEGATE_DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ required "database.existingSecret is required" .Values.database.existingSecret }}
      key: {{ .Values.database.urlKey }}
- name: LEASEGATE_PUBLIC_URL
  value: {{ required "publicUrl is required" .Values.publicUrl | quote }}
- name: LEASEGATE_METRICS_ADDR
  value: {{ .Values.metrics.addr | quote }}
- name: LEASEGATE_LOG_LEVEL
  value: {{ .Values.logLevel | quote }}
- name: LEASEGATE_SHUTDOWN_TIMEOUT
  value: {{ printf "%ds" (int .Values.shutdown.timeoutSeconds) | quote }}
- name: LEASEGATE_OIDC_ISSUER
  value: {{ required "dex.issuer is required" .Values.dex.issuer | quote }}
- name: LEASEGATE_OIDC_CLIENT_ID
  value: {{ .Values.dex.clientId | quote }}
- name: LEASEGATE_OIDC_CLIENT_SECRET
  valueFrom:
    secretKeyRef:
      name: {{ required "dex.clientSecret.existingSecret is required" .Values.dex.clientSecret.existingSecret }}
      key: {{ .Values.dex.clientSecret.key }}
- name: LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY
  valueFrom:
    secretKeyRef:
      name: {{ required "session.auditPseudonymKey.existingSecret is required" .Values.session.auditPseudonymKey.existingSecret }}
      key: {{ .Values.session.auditPseudonymKey.key }}
- name: LEASEGATE_OIDC_REDIRECT_URL
  value: {{ required "dex.redirectUrl is required" .Values.dex.redirectUrl | quote }}
{{- range $k, $env := dict "allowedDomains" "ALLOWED_DOMAINS" "allowedConnectors" "ALLOWED_CONNECTORS" "allowedUsers" "ALLOWED_USERS" "allowedGroups" "ALLOWED_GROUPS" "adminUsers" "ADMIN_USERS" "adminGroups" "ADMIN_GROUPS" "approverUsers" "APPROVER_USERS" "approverGroups" "APPROVER_GROUPS" "auditorUsers" "AUDITOR_USERS" "auditorGroups" "AUDITOR_GROUPS" "selfApproveUsers" "SELF_APPROVE_USERS" }}
{{- with index $.Values.auth $k }}
- name: LEASEGATE_AUTH_{{ $env }}
  value: {{ join "," . | quote }}
{{- end }}
{{- end }}
{{- if .Values.auth.allowAnyDomainUser }}
- name: LEASEGATE_AUTH_ALLOW_ANY_DOMAIN_USER
  value: "true"
{{- end }}
- name: LEASEGATE_DIRECTORY_MODE
  value: {{ .Values.directory.mode | quote }}
{{- with .Values.directory.adminSubject }}
- name: LEASEGATE_DIRECTORY_ADMIN_SUBJECT
  value: {{ . | quote }}
{{- end }}
{{- with .Values.directory.baseUrl }}
- name: LEASEGATE_DIRECTORY_BASE_URL
  value: {{ . | quote }}
{{- end }}
{{- if eq .Values.directory.mode "static" }}
- name: LEASEGATE_DIRECTORY_STATIC_FILE
  value: {{ printf "/var/run/leasegate/static/%s" .Values.directory.static.key | quote }}
{{- end }}
{{- if .Values.trustedCA.existingSecret }}
# Go reads extra roots from SSL_CERT_DIR on top of the image's bundle (private CA for Dex / provider endpoints).
- name: SSL_CERT_DIR
  value: /var/run/leasegate/ca
{{- end }}
{{- if .Values.directory.serviceAccount.existingSecret }}
- name: LEASEGATE_DIRECTORY_SERVICE_ACCOUNT_FILE
  value: {{ printf "/var/run/leasegate/directory/%s" .Values.directory.serviceAccount.key | quote }}
{{- end }}
{{- range $name := keys .Values.tuning | sortAlpha }}
{{- if or (has $name $reserved) (has (trimSuffix "_FILE" $name) $reserved) }}{{ fail (printf "tuning.%s is set by the chart and cannot be overridden" $name) }}{{ end }}
- name: {{ $name }}
  value: {{ index $.Values.tuning $name | toString | quote }}
{{- end }}
{{- end }}

{{/* Optional volumes: Google service-account key Secret, static directory ConfigMap (staging), trusted CA Secret. */}}
{{- define "leasegate.volumes" -}}
{{- $d := .Values.directory }}
{{- if or $d.serviceAccount.existingSecret (eq $d.mode "static") .Values.trustedCA.existingSecret }}
volumes:
  {{- with $d.serviceAccount.existingSecret }}
  - name: directory-sa
    secret: {secretName: {{ . | quote }}, defaultMode: 288}
  {{- end }}
  {{- if eq $d.mode "static" }}
  - name: directory-static
    configMap: {name: {{ required "directory.static.existingConfigMap is required with directory.mode=static" $d.static.existingConfigMap | quote }}}
  {{- end }}
  {{- with .Values.trustedCA.existingSecret }}
  - name: trusted-ca
    secret: {secretName: {{ . | quote }}, items: [{key: {{ $.Values.trustedCA.key | quote }}, path: ca.crt}]}
  {{- end }}
{{- end }}
{{- end }}
{{- define "leasegate.volumeMounts" -}}
{{- $d := .Values.directory }}
{{- if or $d.serviceAccount.existingSecret (eq $d.mode "static") .Values.trustedCA.existingSecret }}
volumeMounts:
  {{- if $d.serviceAccount.existingSecret }}
  - {name: directory-sa, mountPath: /var/run/leasegate/directory, readOnly: true}
  {{- end }}
  {{- if eq $d.mode "static" }}
  - {name: directory-static, mountPath: /var/run/leasegate/static, readOnly: true}
  {{- end }}
  {{- if .Values.trustedCA.existingSecret }}
  - {name: trusted-ca, mountPath: /var/run/leasegate/ca, readOnly: true}
  {{- end }}
{{- end }}
{{- end }}

{{/* Backend binary path inside the image. */}}
{{- define "leasegate.binary" -}}
{{ ternary "/leasegate" "/leasegate-headless" (eq .Values.frontend.mode "embedded") }}
{{- end }}

{{/* ServiceAccount for api/worker/web. */}}
{{- define "leasegate.sa" -}}{{ default (include "leasegate.name" .) .Values.serviceAccount.name }}{{- end }}

{{- define "leasegate.common" -}}
{{- with .Values.imagePullSecrets }}
imagePullSecrets: {{ toYaml . | nindent 2 }}
{{- end }}
automountServiceAccountToken: false
securityContext:
  {{- include "leasegate.podSecurity" . | nindent 2 }}
{{- with .Values.nodeSelector }}
nodeSelector: {{ toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations: {{ toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity: {{ toYaml . | nindent 2 }}
{{- end }}
{{- end }}

{{/* Pod-level grace period covering preStop sleep + HTTP drain + headroom (see values.shutdown). */}}
{{- define "leasegate.terminationGrace" -}}
{{- $s := .Values.shutdown }}
terminationGracePeriodSeconds: {{ add (int $s.preStopSleepSeconds) (int $s.timeoutSeconds) 5 }}
{{- end }}
{{/* Container lifecycle: native sleep action (kubeVersion >= 1.30), no shell needed in the distroless image. */}}
{{- define "leasegate.lifecycle" -}}
{{- with int .Values.shutdown.preStopSleepSeconds }}
lifecycle:
  preStop:
    sleep: {seconds: {{ . }}}
{{- end }}
{{- end }}
