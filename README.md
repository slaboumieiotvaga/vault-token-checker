# Vault Token Checker

Go-экспортёр опрашивает StatefulSet во всех namespace Kubernetes и берёт
`VAULT_TOKEN` из шаблона Pod, включая обычные и init-контейнеры. Поддерживаются
литеральные значения, `secretKeyRef`, `configMapKeyRef` и `envFrom`.
Экспортёр читает текущую конфигурацию StatefulSet и связанных объектов.
Изменение Secret может отразиться в метрике раньше перезапуска Pod.
Подстановки вида `$(VAR)` в значении токена отмечаются как ошибка проверки.

Для каждого уникального токена за один обход экспортёр вызывает Vault
`GET /v1/auth/token/lookup-self`. Токену нужен доступ `read` к
`auth/token/lookup-self`. При нескольких токенах в одном StatefulSet
метрика показывает минимальный TTL. Vault возвращает TTL в секундах.
`-1` означает, что Vault признал токен недействительным или проверка
завершилась ошибкой. Например, ответ `403 permission denied` без
`invalid token` даёт `-1` и учитывается как ошибка проверки.
Токены отсутствуют в логах и метриках.

```prometheus
token_ttl{engine="insure-users",secret="ois-policy-nsg-b2b-sales-integration",namespace="production"} 2.1089846e+07
token_ttl{engine="insure-users",secret="ois-policy-task",namespace="production"} -1
```

StatefulSet без токена пропускаются. Если проверка хотя бы одного токена
StatefulSet завершилась ошибкой, его `token_ttl` равен `-1`.
Метрика `vault_token_checker_failed_statefulsets` показывает число
StatefulSet с неполной проверкой. Экспортёр пишет JSON-логи в stderr.
Записи об ошибках проверки содержат поля `namespace`, `statefulset` и `error`.

До первого завершённого обхода
или после ошибки обхода целиком `/metrics` возвращает HTTP 503.

## Развёртывание

Соберите и отправьте образ в доступный кластеру registry.

```sh
docker build -t registry.example.com/vault-token-checker:1.0.0 .
docker push registry.example.com/vault-token-checker:1.0.0
```

```sh
helm upgrade --install vault-token-checker ./charts/vault-token-checker \
  --namespace monitoring --create-namespace \
  --set image.repository=registry.example.com/vault-token-checker \
  --set-string image.tag=1.0.0 \
  --set vault.address=https://vault.example.com:8200

kubectl -n monitoring port-forward svc/vault-token-checker 8080:8080
curl -fsS http://localhost:8080/metrics
```

Настройки можно передать файлом через `-f`. В
[`values.yaml`](charts/vault-token-checker/values.yaml) доступны параметры
образа, Vault, интервала обхода и порта Service.

Для Vault с сертификатом от внутреннего УЦ добавьте к команде установки
`--set-file vault.caPem=./ca.crt`. Файл должен содержать сертификат УЦ
в формате PEM. При необходимости добавьте в тот же файл промежуточные
сертификаты УЦ. Чарт смонтирует сертификаты, а экспортёр добавит их
к системным доверенным CA и проверит имя хоста Vault. При изменении
`vault.caPem` через `helm upgrade` Deployment перезапустит Pod.

Для существующего ConfigMap укажите `vault.caConfigMap` и `vault.caKey`.
ConfigMap должен находиться в namespace релиза. После обновления
сертификатов в этом ConfigMap выполните
`kubectl -n monitoring rollout restart deployment/vault-token-checker`,
чтобы экспортёр перечитал файл.

ServiceAccount получает право `list` для StatefulSet и по умолчанию
`get` для Secret и ConfigMap во всех namespace. Если соответствующие
ссылки не используются, установите `rbac.readSecrets=false` или
`rbac.readConfigMaps=false`.

Чарт по умолчанию создаёт ServiceMonitor для `/metrics`. В кластере
должен быть установлен CRD `servicemonitors.monitoring.coreos.com` от
Prometheus Operator. В кластере без этого CRD установите
`serviceMonitor.enabled=false`.

Namespace релиза должен попадать в `serviceMonitorNamespaceSelector`
вашего Prometheus. Если `serviceMonitorSelector` требует метки, задайте
их через `serviceMonitor.labels`. Например, если Prometheus выбирает
`release: kube-prometheus-stack`, добавьте
`--set serviceMonitor.labels.release=kube-prometheus-stack`.

Prometheus опрашивает `/metrics` раз в минуту по умолчанию. Опрос читает
готовый снимок, а обращения к Vault запускаются по `scan.interval`.
`honorLabels` сохраняет в `token_ttl` метку `namespace` StatefulSet при
совпадении с меткой цели Prometheus.

| Переменная | Назначение |
|---|---|
| `VAULT_ADDR` | Обязательный адрес Vault |
| `VAULT_CACERT` | Путь к PEM-файлу CA для Vault, если нужен свой CA |
| `VAULT_NAMESPACE` | Namespace Vault Enterprise, общий для проверяемых токенов |
| `SCAN_INTERVAL` | Пауза между обходами, по умолчанию `12h`. Первый обход начинается сразу при запуске |
| `SCAN_TIMEOUT` | Максимальное время одного обхода, по умолчанию `5m` |
| `LISTEN_ADDR` | Адрес HTTP-сервера, по умолчанию `:8080` |
| `KUBE_API_URL` | Адрес Kubernetes API для запуска вне кластера |
| `KUBE_TOKEN_FILE` | Путь к файлу с bearer-токеном Kubernetes |
| `KUBE_CA_FILE` | Путь к PEM-файлу CA для Kubernetes API |

Для локальной проверки можно в одном терминале запустить `kubectl proxy`,
а в другом выполнить команду, подставив адрес Vault. Нужен Go 1.23 или новее.

```sh
VAULT_ADDR=https://vault.example.com:8200 KUBE_API_URL=http://127.0.0.1:8001 go run .
```
