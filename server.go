package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func normalizeMode(mode string) (string, error) {
	switch mode {
	case "":
		return "personal", nil
	case "cli", "ui", "personal", "system":
		return mode, nil
	default:
		return "", errors.New("mode must be personal, system, cli, or ui")
	}
}

func validateListenerConfiguration(httpsPort, httpPort, controlPort int, systemMode bool) error {
	if httpsPort < 1 || httpsPort > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if httpPort < 0 || httpPort > 65535 {
		return errors.New("http-port must be between 0 and 65535")
	}
	if controlPort < 1 || controlPort > 65535 {
		return errors.New("control-port must be between 1 and 65535")
	}
	if httpPort != 0 && httpPort == httpsPort {
		return errors.New("http-port must differ from port")
	}
	if !systemMode && controlPort == httpsPort {
		return errors.New("control-port must differ from port")
	}
	if !systemMode && httpPort != 0 && controlPort == httpPort {
		return errors.New("control-port must differ from http-port")
	}
	return nil
}

func runDaemon(args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	port := fs.Int("port", defaultPort, "local HTTPS port")
	httpPort := fs.Int("http-port", 80, "loopback HTTP redirect port; set to 0 to disable")
	apiPort := fs.Int("control-port", controlPort, "loopback control API port")
	mode := fs.String("mode", "", "gateway mode: personal (default), system, cli, or ui")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("daemon does not accept positional arguments")
	}
	runMode, err := normalizeMode(*mode)
	if err != nil {
		return err
	}
	serviceMode := runMode
	interfaceMode := "both"
	if runMode == "cli" || runMode == "ui" {
		serviceMode = "personal"
		interfaceMode = runMode
	}
	if serviceMode == "system" {
		// System mode has one unprivileged input surface: the peer-authenticated
		// registration socket. Root-token management and the browser dashboard
		// are deliberately not exposed by this privileged gateway.
		interfaceMode = "system"
	}
	if err := validateListenerConfiguration(*port, *httpPort, *apiPort, serviceMode == "system"); err != nil {
		return err
	}
	if serviceMode == "system" {
		if err := validateSystemMode(); err != nil {
			return err
		}
	}
	dataDir, err := dataDirectory()
	if serviceMode == "system" {
		dataDir, err = systemDataDirectory()
	}
	if err != nil {
		return err
	}
	if err := recoverLifecycleState(dataDir); err != nil {
		return err
	}
	lock, err := acquireDaemonLock(dataDir)
	if err != nil {
		return err
	}
	defer lock.release()
	namespace, err := namespaceName()
	if err != nil {
		return err
	}
	manager, err := newManager(dataDir)
	if err != nil {
		return err
	}
	var systemRegistry *systemServiceRegistry
	if serviceMode == "system" {
		systemRegistry = manager.enableSystemRegistry()
	}
	ca, err := loadOrCreateCA(dataDir)
	if err != nil {
		return err
	}
	if serviceMode == "system" {
		if err := publishSystemRootCertificate(dataDir); err != nil {
			return fmt.Errorf("publish system root certificate: %w", err)
		}
	}
	var token, csrf string
	if serviceMode != "system" {
		token, err = ensureToken(dataDir)
		if err != nil {
			return err
		}
		csrf, err = randomToken()
		if err != nil {
			return err
		}
	}
	signalCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	ctx, stop := context.WithCancel(signalCtx)
	defer stop()
	health := newDaemonHealth()
	gateway := &gateway{manager: manager, ca: ca, csrf: csrf, stop: stop, dashboardEnabled: interfaceMode != "cli" && interfaceMode != "system", health: health}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}, GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
		certificate, err := gateway.certificateFor(info.ServerName)
		if err != nil {
			logInternalError("select TLS certificate", err)
		}
		return certificate, err
	}}
	go manager.watchServiceLeases(ctx)
	go gateway.proxyManager().watch(ctx)
	servers := make([]*http.Server, 0, 5)
	start := func(network, address string, handler http.Handler, config *tls.Config) error {
		ln, err := net.Listen(network, address)
		if err != nil {
			return err
		}
		srv := &http.Server{Handler: handler, ReadTimeout: 30 * time.Second, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 64 << 10, TLSConfig: config}
		servers = append(servers, srv)
		go func() {
			if config != nil {
				_ = srv.Serve(tls.NewListener(ln, config))
				return
			}
			_ = srv.Serve(ln)
		}()
		return nil
	}
	if err := start("tcp4", fmt.Sprintf("127.0.0.1:%d", *port), gateway, tlsConfig); err != nil {
		return fmt.Errorf("listen on HTTPS port %d: %w", *port, err)
	}
	if err := start("tcp6", fmt.Sprintf("[::1]:%d", *port), gateway, tlsConfig); err != nil {
		fmt.Fprintf(os.Stderr, "warning: IPv6 listener unavailable: %v\n", err)
	}
	if *httpPort != 0 {
		redirect := httpsRedirectHandler(*port)
		if err := start("tcp4", fmt.Sprintf("127.0.0.1:%d", *httpPort), redirect, nil); err != nil {
			return fmt.Errorf("listen on HTTP redirect port %d: %w", *httpPort, err)
		}
		if err := start("tcp6", fmt.Sprintf("[::1]:%d", *httpPort), redirect, nil); err != nil {
			fmt.Fprintf(os.Stderr, "warning: IPv6 HTTP redirect listener unavailable: %v\n", err)
		}
	}
	if serviceMode != "system" {
		if routerListener, cleanupRouterSocket, supported, err := openUnixRouterSocket(dataDir); err != nil {
			return fmt.Errorf("open personal router socket: %w", err)
		} else if supported {
			routerServer := &http.Server{Handler: gateway, ReadTimeout: 30 * time.Second, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 64 << 10}
			servers = append(servers, routerServer)
			defer cleanupRouterSocket()
			go func() { _ = routerServer.Serve(routerListener) }()
		}
	}
	if serviceMode != "system" {
		// UI-only mode retains only authenticated lifecycle endpoints on the local
		// control listener. Route-management endpoints remain disabled.
		control := controlHandler(manager, token, interfaceMode != "ui", lifecycleControl{mode: serviceMode, namespace: namespace, stop: stop})
		if unixListener, cleanupUnixSocket, supported, err := openUnixControlSocket(dataDir); err != nil {
			return fmt.Errorf("open Unix control socket: %w", err)
		} else if supported {
			unixServer := &http.Server{Handler: control, ReadTimeout: 30 * time.Second, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 64 << 10}
			servers = append(servers, unixServer)
			defer cleanupUnixSocket()
			go func() { _ = unixServer.Serve(unixListener) }()
		}
		if err := start("tcp4", fmt.Sprintf("127.0.0.1:%d", *apiPort), control, nil); err != nil {
			return fmt.Errorf("listen on control port: %w", err)
		}
		if err := saveRuntimeState(dataDir, runtimeState{ControlPort: *apiPort, PID: os.Getpid(), Mode: serviceMode}); err != nil {
			return fmt.Errorf("save runtime state: %w", err)
		}
		defer func() { _ = removeRuntimeState(dataDir) }()
	}
	if serviceMode == "system" {
		listener, cleanupSystemSocket, supported, err := openSystemControlSocket()
		if err != nil {
			return fmt.Errorf("open system control socket: %w", err)
		}
		if !supported {
			return errors.New("system control socket is unavailable on this platform")
		}
		systemServer := &http.Server{Handler: systemControlHandler(systemRegistry), ConnContext: systemConnContext, ReadTimeout: 30 * time.Second, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 64 << 10}
		servers = append(servers, systemServer)
		defer cleanupSystemSocket()
		go func() { _ = systemServer.Serve(listener) }()
	}
	health.ready.Store(true)
	if interfaceMode == "cli" {
		fmt.Printf("%s is running in CLI mode. Data: %s\n", productName, dataDir)
	} else if serviceMode == "system" {
		fmt.Printf("%s system gateway is running. Data: %s\n", productName, dataDir)
	} else {
		fmt.Printf("%s is running in %s mode. Dashboard: https://%s (data: %s)\n", productName, serviceMode, dashboardHost, dataDir)
	}
	<-ctx.Done()
	health.ready.Store(false)
	health.draining.Store(true)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return shutdownServers(shutdownCtx, servers, gateway.proxyManager())
}
