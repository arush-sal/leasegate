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
{{- $reserved := list "LEASEGATE_EMAIL_ENABLED" "LEASEGATE_EMAIL_SMTP_ADDR" "LEASEGATE_EMAIL_FROM" "LEASEGATE_EMAIL_USERNAME" "LEASEGATE_EMAIL_PASSWORD" "LEASEGATE_EMAIL_START_TLS" "LEASEGATE_SLACK_ENABLED" "LEASEGATE_SLACK_SIGNING_SECRET" "LEASEGATE_SLACK_BOT_TOKEN" "LEASEGATE_SLACK_ENDPOINT" "LEASEGATE_JIRA_ENABLED" "LEASEGATE_JIRA_WEBHOOK_SECRET" "LEASEGATE_JIRA_BASE_URL" "LEASEGATE_JIRA_API_USER" "LEASEGATE_JIRA_API_TOKEN" "LEASEGATE_JIRA_CATALOG_FIELD" "LEASEGATE_JIRA_DURATION_FIELD" "LEASEGATE_JIRA_REASON_FIELD" "LEASEGATE_JIRA_PROJECT_KEY" "LEASEGATE_JIRA_STATUS_TRACKING" "LEASEGATE_ENV" "LEASEGATE_PROVIDERS_MODE" "LEASEGATE_DATABASE_URL" "LEASEGATE_DATABASE_APP_ROLE" "LEASEGATE_DATABASE_ALLOW_OWNER_ROLE" "LEASEGATE_SCOPES_FILE" "LEASEGATE_POLICY_DATA_FILE" "LEASEGATE_OIDC_MODE" "LEASEGATE_OIDC_REQUIRE_HOSTED_DOMAIN" "LEASEGATE_PUBLIC_URL" "LEASEGATE_OIDC_ISSUER" "LEASEGATE_OIDC_CLIENT_ID" "LEASEGATE_OIDC_CLIENT_SECRET" "LEASEGATE_OIDC_REDIRECT_URL" "LEASEGATE_METRICS_ADDR" "LEASEGATE_LOG_LEVEL" "LEASEGATE_SESSION_INSECURE_DEV_COOKIES" "LEASEGATE_SESSION_AUDIT_PSEUDONYM_KEY" "LEASEGATE_DIRECTORY_MODE" "LEASEGATE_DIRECTORY_STATIC_FILE" "LEASEGATE_DIRECTORY_SERVICE_ACCOUNT_FILE" "LEASEGATE_DIRECTORY_ADMIN_SUBJECT" "LEASEGATE_DIRECTORY_BASE_URL" "LEASEGATE_HTTP_ADDR" "LEASEGATE_SHUTDOWN_TIMEOUT" "LEASEGATE_PROVIDERS_MOCK_STATE_PATH" "LEASEGATE_PROVIDERS_AWS_ENABLED" "LEASEGATE_PROVIDERS_AWS_ACCOUNT_ID" "LEASEGATE_PROVIDERS_AWS_REGION" "LEASEGATE_PROVIDERS_AWS_ENDPOINT" "LEASEGATE_PROVIDERS_AWS_ALLOW_CUSTOM_ENDPOINT" "LEASEGATE_PROVIDERS_EKS_ENABLED" "LEASEGATE_PROVIDERS_EKS_ACCOUNT_ID" "LEASEGATE_PROVIDERS_EKS_REGIONS" "LEASEGATE_PROVIDERS_EKS_ENDPOINT" "LEASEGATE_PROVIDERS_GITHUB_ENABLED" "LEASEGATE_PROVIDERS_GITHUB_APP_ID" "LEASEGATE_PROVIDERS_GITHUB_PRIVATE_KEY" "LEASEGATE_PROVIDERS_GITHUB_ENDPOINT" "LEASEGATE_GITHUB_LINK_CLIENT_ID" "LEASEGATE_GITHUB_LINK_CLIENT_SECRET" "LEASEGATE_GITHUB_LINK_AUTH_ENDPOINT" "LEASEGATE_GITHUB_LINK_ENDPOINT" "LEASEGATE_AUTH_ALLOWED_DOMAINS" "LEASEGATE_AUTH_ALLOWED_CONNECTORS" "LEASEGATE_AUTH_ALLOWED_USERS" "LEASEGATE_AUTH_ALLOWED_GROUPS" "LEASEGATE_AUTH_ADMIN_USERS" "LEASEGATE_AUTH_ADMIN_GROUPS" "LEASEGATE_AUTH_APPROVER_USERS" "LEASEGATE_AUTH_APPROVER_GROUPS" "LEASEGATE_AUTH_AUDITOR_USERS" "LEASEGATE_AUTH_AUDITOR_GROUPS" "LEASEGATE_AUTH_SELF_APPROVE_USERS" "LEASEGATE_AUTH_ALLOW_ANY_DOMAIN_USER" "LEASEGATE_AUTH_REQUESTER_DOMAINS" -}}
{{- /* NAME_FILE would also override a reserved NAME (config reads both), so reserve the _FILE form too. */ -}}
{{- if and (eq .Values.env "production") (eq .Values.directory.mode "static") }}{{ fail "directory.mode=static is not allowed with env=production" }}{{ end }}
- name: LEASEGATE_ENV
  value: {{ .Values.env | quote }}
{{- /* component (api|worker|migrate) comes from a merged dict; the migrate Job may use a separate owner-role Secret. */ -}}
{{- $comp := .component | default "" }}
{{- $db := .Values.database }}
{{- $dbSecret := required "database.existingSecret is required" $db.existingSecret }}
{{- $dbKey := $db.urlKey }}
{{- if eq $comp "migrate" }}{{ $dbSecret = $db.migrate.existingSecret | default $dbSecret }}{{ $dbKey = $db.migrate.urlKey | default $dbKey }}{{ end }}
- name: LEASEGATE_DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ $dbSecret }}
      key: {{ $dbKey }}
{{- if and (eq $comp "migrate") $db.appRole }}
- name: LEASEGATE_DATABASE_APP_ROLE
  value: {{ $db.appRole | quote }}
{{- end }}
{{- if and (ne $comp "migrate") $db.allowOwnerRole }}
- name: LEASEGATE_DATABASE_ALLOW_OWNER_ROLE
  value: "true"
{{- end }}
{{- if and (eq $comp "migrate") .Values.scopes }}
- name: LEASEGATE_SCOPES_FILE
  value: /etc/leasegate/scopes.yaml
{{- end }}
{{- if include "leasegate.policyDataMount" . }}
- name: LEASEGATE_POLICY_DATA_FILE
  value: /etc/leasegate/policy-data/policy-data.yaml
{{- end }}
- name: LEASEGATE_OIDC_MODE
  value: {{ .Values.oidc.mode | quote }}
{{- if not (kindIs "invalid" .Values.oidc.requireHostedDomain) }}
- name: LEASEGATE_OIDC_REQUIRE_HOSTED_DOMAIN
  value: {{ .Values.oidc.requireHostedDomain | toString | quote }}
{{- end }}
{{- $p := .Values.providers }}
{{- $mode := $p.mode | default "none" }}
{{- if and (has $mode (list "mock" "fake")) (or $p.aws.enabled $p.eks.enabled $p.github.enabled) (not $p.allowMockWithReal) }}
{{- fail (printf "providers.mode=%s with a real provider (aws/eks/github) enabled; use mode none, or set providers.allowMockWithReal=true (staging/dev only)" $mode) }}
{{- end }}
- name: LEASEGATE_PROVIDERS_MODE
  value: {{ $mode | quote }}
{{- if has $comp (list "api" "worker") }}
{{- with $p.aws }}{{ if .enabled }}
- name: LEASEGATE_PROVIDERS_AWS_ENABLED
  value: "true"
- name: LEASEGATE_PROVIDERS_AWS_ACCOUNT_ID
  value: {{ .accountId | quote }}
- name: LEASEGATE_PROVIDERS_AWS_REGION
  value: {{ .region | quote }}
{{- end }}{{ end }}
{{- with $p.eks }}{{ if .enabled }}
- name: LEASEGATE_PROVIDERS_EKS_ENABLED
  value: "true"
- name: LEASEGATE_PROVIDERS_EKS_ACCOUNT_ID
  value: {{ .accountId | quote }}
- name: LEASEGATE_PROVIDERS_EKS_REGIONS
  value: {{ join "," .regions | quote }}
{{- end }}{{ end }}
{{- with $p.github }}{{ if .enabled }}
- name: LEASEGATE_PROVIDERS_GITHUB_ENABLED
  value: "true"
- name: LEASEGATE_PROVIDERS_GITHUB_APP_ID
  value: {{ .appId | quote }}
{{- if eq $comp "worker" }}
- name: LEASEGATE_PROVIDERS_GITHUB_PRIVATE_KEY_FILE
  value: {{ printf "/var/run/leasegate/github/%s" .privateKey.key | quote }}
{{- end }}
{{- end }}{{ end }}
{{- end }}
{{- with .Values.githubLink }}{{ if and $comp (eq $comp "api") .clientId }}
- name: LEASEGATE_GITHUB_LINK_CLIENT_ID
  value: {{ .clientId | quote }}
- name: LEASEGATE_GITHUB_LINK_CLIENT_SECRET
  valueFrom:
    secretKeyRef:
      name: {{ required "githubLink.clientSecret.existingSecret is required with githubLink.clientId" .clientSecret.existingSecret }}
      key: {{ .clientSecret.key }}
{{- end }}{{ end }}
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
{{- range $k, $env := dict "allowedDomains" "ALLOWED_DOMAINS" "allowedConnectors" "ALLOWED_CONNECTORS" "allowedUsers" "ALLOWED_USERS" "allowedGroups" "ALLOWED_GROUPS" "adminUsers" "ADMIN_USERS" "adminGroups" "ADMIN_GROUPS" "approverUsers" "APPROVER_USERS" "approverGroups" "APPROVER_GROUPS" "auditorUsers" "AUDITOR_USERS" "auditorGroups" "AUDITOR_GROUPS" "selfApproveUsers" "SELF_APPROVE_USERS" "requesterDomains" "REQUESTER_DOMAINS" }}
{{- if not (and (eq $k "allowedConnectors") (eq $.Values.oidc.mode "google")) }}
{{- with index $.Values.auth $k }}
- name: LEASEGATE_AUTH_{{ $env }}
  value: {{ join "," . | quote }}
{{- end }}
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

{{/* Optional volumes: Google service-account key Secret, static directory ConfigMap (staging), trusted CA Secret,
GitHub App key Secret (worker only), scopes ConfigMap (migrate only). Needs the merged .component. */}}
{{- define "leasegate.hasVolumes" -}}
{{- $d := .Values.directory -}}
{{- if or $d.serviceAccount.existingSecret (eq $d.mode "static") .Values.trustedCA.existingSecret (include "leasegate.ghKey" .) (include "leasegate.scopesMount" .) (include "leasegate.policyDataMount" .) }}yes{{ end -}}
{{- end }}
{{- define "leasegate.ghKey" -}}{{ if and (eq (.component | default "") "worker") .Values.providers.github.enabled }}{{ required "providers.github.privateKey.existingSecret is required with providers.github.enabled" .Values.providers.github.privateKey.existingSecret }}{{ end }}{{- end }}
{{- /* policy.data (approver groups) is evaluated by api (and its doctor init container) and worker. */ -}}
{{- define "leasegate.policyDataMount" -}}{{ if and (has (.component | default "") (list "api" "worker")) .Values.policy.data }}yes{{ end }}{{- end }}
{{- define "leasegate.scopesMount" -}}{{ if and (eq (.component | default "") "migrate") .Values.scopes }}yes{{ end }}{{- end }}
{{- define "leasegate.volumes" -}}
{{- $d := .Values.directory }}
{{- if include "leasegate.hasVolumes" . }}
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
  {{- with include "leasegate.ghKey" . }}
  - name: github-key
    secret: {secretName: {{ . | quote }}, defaultMode: 288}
  {{- end }}
  {{- if include "leasegate.scopesMount" . }}
  - name: scopes
    configMap: {name: {{ include "leasegate.name" . }}-scopes}
  {{- end }}
  {{- if include "leasegate.policyDataMount" . }}
  - name: policy-data
    configMap: {name: {{ include "leasegate.name" . }}-policy-data}
  {{- end }}
{{- end }}
{{- end }}
{{- define "leasegate.volumeMounts" -}}
{{- $d := .Values.directory }}
{{- if include "leasegate.hasVolumes" . }}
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
  {{- if include "leasegate.ghKey" . }}
  - {name: github-key, mountPath: /var/run/leasegate/github, readOnly: true}
  {{- end }}
  {{- if include "leasegate.scopesMount" . }}
  - {name: scopes, mountPath: /etc/leasegate/scopes.yaml, subPath: scopes.yaml, readOnly: true}
  {{- end }}
  {{- if include "leasegate.policyDataMount" . }}
  - {name: policy-data, mountPath: /etc/leasegate/policy-data, readOnly: true}
  {{- end }}
{{- end }}
{{- end }}

{{/* Backend binary path inside the image. */}}
{{- define "leasegate.binary" -}}
{{ ternary "/leasegate" "/leasegate-headless" (eq .Values.frontend.mode "embedded") }}
{{- end }}

{{/* Per-component ServiceAccount name (serviceAccount.<comp>.name overrides). Call with (dict "root" . "comp" "api"). */}}
{{- define "leasegate.sa" -}}{{ (index .root.Values.serviceAccount .comp).name | default (printf "%s-%s" (include "leasegate.name" .root) .comp) }}{{- end }}

{{/* Container port parsed from metrics.addr (":9090" or "host:9090"). */}}
{{- define "leasegate.metricsPort" -}}{{ regexFind "[0-9]+$" .Values.metrics.addr | default "9090" }}{{- end }}

{{/* Pod annotations: podAnnotations plus optional prometheus.io scrape hints (api, worker). */}}
{{- define "leasegate.podAnnotations" -}}
{{- $a := deepCopy .Values.podAnnotations }}
{{- with .Values.policy.data }}
{{- /* policy data is read at process start: roll api and worker when it changes. */ -}}
{{- $_ := set $a "checksum/policy-data" (toJson . | sha256sum) }}
{{- end }}
{{- if .Values.metrics.prometheusAnnotations.enabled }}
{{- $_ := set $a "prometheus.io/scrape" "true" }}
{{- $_ := set $a "prometheus.io/port" (include "leasegate.metricsPort" .) }}
{{- $_ := set $a "prometheus.io/path" "/metrics" }}
{{- end }}
{{- with $a }}{{ toYaml . }}{{ end }}
{{- end }}

{{/* ArgoCD sync-wave annotation for Deployments in migrate.mode=argocdWave. */}}
{{- define "leasegate.deployWave" -}}
{{- if eq .Values.migrate.mode "argocdWave" }}
annotations:
  argocd.argoproj.io/sync-wave: "2"
{{- end }}
{{- end }}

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
