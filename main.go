package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"BeatleZhis/lego-vault-sync/config"
	"BeatleZhis/lego-vault-sync/lego"
	"BeatleZhis/lego-vault-sync/logging"
	"BeatleZhis/lego-vault-sync/vault"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/providers/dns"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	log "github.com/sirupsen/logrus"
)

const (
	configPath      = "config.yaml"
	metricsAddr     = ":8888"
	shutdownTimeout = 10 * time.Second

	// Пауза между попытками инициализации ACME-клиента (Vault, регистрация
	// аккаунта у CA). Ошибки инициализации не завершают процесс: сервис
	// пишет их в лог и повторяет попытку с экспоненциальным бэкоффом,
	// иначе рестарт пода без сохранённого аккаунта расходует лимит
	// регистраций Let's Encrypt.
	initRetryDelay = time.Minute
	maxRetryDelay  = 30 * time.Minute
	// Запас поверх Retry-After от CA, чтобы не попасть в лимит на границе окна.
	retryAfterBuffer = time.Minute
)

func init() {
	logging.Setup()
}

func main() {
	if err := run(); err != nil {
		log.WithError(err).Error("сервис остановлен с ошибкой")
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	if err := logging.SetLevel(cfg.LogLevel); err != nil {
		return fmt.Errorf("неизвестный уровень логирования %q: %w", cfg.LogLevel, err)
	}

	log.WithFields(log.Fields{
		"dns_provider":        cfg.DNSProvider,
		"domains":             cfg.Certs.Domains,
		"check_interval":      (time.Duration(cfg.CheckCertIntervalMin) * time.Minute).String(),
		"refresh_before_days": cfg.CertRefreshIntervalDays,
		"vault_address":       cfg.Vault.Address,
		"mount_path":          cfg.Vault.MountPath,
		"auth_type":           cfg.Vault.AuthType,
		"lego_directory":      cfg.LegoDirectory,
		"account_secret_path": cfg.Vault.AccountSecretPath(cfg.LegoDirectory),
		"log_level":           cfg.LogLevel,
	}).Info("конфигурация загружена")

	registry := prometheus.NewRegistry()
	registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	certUpdateErrors := prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "lvs_cert_update_errors",
			Help: "Количество ошибок выпуска и сохранения сертификатов по доменам.",
		},
		[]string{"cert"},
	)
	registry.MustRegister(certUpdateErrors)

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if _, err := w.Write([]byte("ok")); err != nil {
			log.WithError(err).Debug("не удалось отправить ответ /health")
		}
	})

	server := &http.Server{
		Addr:              metricsAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// DNS-провайдер настраивается переменными окружения (см. документацию lego).
	// Отсутствие обязательных переменных — ошибка конфигурации: завершаемся,
	// чтобы она была видна сразу, а не в середине цикла обновления.
	provider, err := dns.NewDNSChallengeProviderByName(cfg.DNSProvider)
	if err != nil {
		return fmt.Errorf("не удалось инициализировать DNS-провайдера %q: %w", cfg.DNSProvider, err)
	}

	serverErr := make(chan error, 1)
	go func() {
		log.WithField("addr", metricsAddr).Info("HTTP-сервер запущен")
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- fmt.Errorf("HTTP-сервер на %s завершился с ошибкой: %w", metricsAddr, err)
		}
	}()

	interval := time.Duration(cfg.CheckCertIntervalMin) * time.Minute
	retryDelay := initRetryDelay

	// HTTP-сервер и /health доступны с самого старта, даже пока ACME-клиент
	// не создан (например, при rate limit Let's Encrypt) — оркестратор
	// не считает под мёртвым и не рестартит его.
	var legoClient *lego.Client

	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Info("получен сигнал остановки, завершаем работу")
			shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
			defer cancel()
			if err := server.Shutdown(shutdownCtx); err != nil {
				return fmt.Errorf("не удалось корректно остановить HTTP-сервер: %w", err)
			}
			return nil

		case err := <-serverErr:
			return err

		case <-timer.C:
			// Клиент создаётся лениво и переживает ошибки: недоступность Vault
			// или rate limit CA не должны перезапускать под.
			if legoClient == nil {
				client, err := initACMEClient(ctx, cfg, provider)
				if err != nil {
					if ctx.Err() != nil {
						// Инициализация прервана сигналом остановки — обработает ветка ctx.Done().
						continue
					}

					wait, next := nextInitRetry(err, retryDelay)
					retryDelay = next

					log.WithError(err).
						WithField("retry_in", wait.Round(time.Second).String()).
						Error("не удалось инициализировать ACME-клиент, повторим позже")

					timer.Reset(wait)
					continue
				}
				legoClient = client
				retryDelay = initRetryDelay
			}

			checkAll(ctx, cfg, legoClient, certUpdateErrors)
			timer.Reset(interval)
		}
	}
}

// nextInitRetry вычисляет паузу до следующей попытки инициализации ACME-клиента
// и новое значение бэкоффа. При rate limit используется подсказка CA
// (retry after), иначе — экспоненциальный бэкофф с потолком maxRetryDelay.
func nextInitRetry(err error, retryDelay time.Duration) (wait, next time.Duration) {
	if after, ok := lego.RetryAfter(err); ok {
		return after + retryAfterBuffer, retryDelay
	}

	next = min(retryDelay*2, maxRetryDelay)

	return retryDelay, next
}

// initACMEClient подключается к Vault и создаёт ACME-клиента, восстанавливая
// или регистрируя аккаунт. Ошибка (Vault недоступен, rate limit CA и т.п.)
// не является фатальной: вызывающий код повторит попытку позже, при этом
// ключ аккаунта уже сохранён в Vault, поэтому новые аккаунты не создаются.
func initACMEClient(ctx context.Context, cfg config.Config, provider challenge.Provider) (*lego.Client, error) {
	vaultClient, err := vault.NewVaultConnect(cfg.Vault)
	if err != nil {
		return nil, fmt.Errorf("не удалось подключиться к Vault: %w", err)
	}

	accountStore := vault.NewAccountStore(
		vaultClient,
		cfg.Vault.MountPath,
		cfg.Vault.AccountSecretPath(cfg.LegoDirectory),
	)

	return lego.LegoClient(ctx, cfg.Certs.Email, provider, cfg.LegoDirectory, accountStore)
}

// checkAll делает одну итерацию проверки всех доменов из конфигурации.
func checkAll(ctx context.Context, cfg config.Config, legoClient *lego.Client, updateErrors *prometheus.CounterVec) {
	// Клиент пересоздаётся на каждой итерации: это заодно продлевает
	// авторизацию AppRole, если TTL токена меньше интервала проверки.
	vaultClient, err := vault.NewVaultConnect(cfg.Vault)
	if err != nil {
		log.WithError(err).WithField("vault_address", cfg.Vault.Address).
			Error("не удалось подключиться к Vault, итерация проверки пропущена")
		return
	}

	// Домены уже сгруппированы: wildcard и его apex-домен выпускаются
	// одним сертификатом (см. Config.CertGroups).
	for _, group := range cfg.CertGroups() {
		if ctx.Err() != nil {
			return
		}

		secretPath := cfg.Vault.SecretPath(group.Path)
		fields := log.Fields{
			"domain":      group.Path,
			"domains":     group.Domains,
			"mount_path":  cfg.Vault.MountPath,
			"secret_path": secretPath,
		}

		log.WithFields(fields).Info("проверяем сертификат")

		if vault.CheckCertValid(vaultClient, secretPath, cfg.Vault.MountPath, cfg.CertRefreshIntervalDays) {
			log.WithFields(fields).Debug("сертификат обновлять не требуется")
			continue
		}

		certs, err := lego.GetCert(legoClient, group.Domains)
		if err != nil {
			log.WithError(err).WithFields(fields).Error("не удалось выпустить сертификат")
			updateErrors.WithLabelValues(group.Path).Inc()
			continue
		}

		if err := vault.WriteCert(vaultClient, secretPath, cfg.Vault.MountPath, certs); err != nil {
			log.WithError(err).WithFields(fields).Error("не удалось сохранить сертификат в Vault")
			updateErrors.WithLabelValues(group.Path).Inc()
			continue
		}

		log.WithFields(fields).Info("сертификат обновлён")
	}
}
