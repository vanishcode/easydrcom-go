package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/vanishcode/easydrcom-go/config"
	"github.com/vanishcode/easydrcom-go/session"
	"github.com/vanishcode/easydrcom-go/util"
)

var log = util.NewLogger(util.SectionSYS)

func main() {
	configPath := flag.String("c", "config.yaml", "path to config file")
	flag.Parse()

	fmt.Println("[EasyDrcom-Go v0.9 - Go rewrite of EasyDrcom for HITwh]")
	fmt.Println()

	log.Info("Loading config", "path", *configPath)
	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		log.Error("Failed to load config", "err", err)
		os.Exit(1)
	}

	log.Info("Config loaded", "mode", cfg.General.Mode, "nic", cfg.Local.NIC)

	sess, err := session.New(cfg)
	if err != nil {
		log.Error("Failed to initialize session", "err", err)
		os.Exit(1)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)

	if cfg.General.AutoOnline {
		log.Info("Auto-connecting...")
		if err := sess.GoOnline(); err != nil {
			log.Error("Failed to go online", "err", err)
		}
	} else {
		fmt.Println("Enter 'online' to connect.")
	}

	fmt.Println("Commands: online, offline, quit, help")
	// Stdin may block indefinitely. Keep shutdown on the main goroutine so
	// EOF, quit and signals all wait for the same cleanup before exiting.
	done := make(chan struct{})
	go func() {
		commandLoop(os.Stdin, sess)
		close(done)
	}()
	select {
	case <-done:
	case <-signals:
	}
	sess.Close()
	fmt.Println("Bye!")
}

func commandLoop(input io.Reader, sess *session.Session) {
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		cmd := strings.TrimSpace(scanner.Text())
		switch cmd {
		case "online":
			if err := sess.GoOnline(); err != nil {
				log.Warn("Failed to go online", "err", err)
			}
		case "offline":
			if err := sess.GoOffline(); err != nil {
				log.Warn("Failed to go offline", "err", err)
			} else {
				log.Info("Offline")
			}
		case "quit":
			return
		case "help":
			fmt.Println("EasyDrcom-Go v0.9 - Go rewrite of EasyDrcom for HITwh")
			fmt.Println("Commands:")
			fmt.Println("  online  - connect to network")
			fmt.Println("  offline - disconnect from network")
			fmt.Println("  quit    - exit program")
			fmt.Println("  help    - show this help")

		case "":
			// ignore empty input

		default:
			fmt.Printf("Unknown command: %s\n", cmd)
		}
	}
	if err := scanner.Err(); err != nil {
		log.Error("Reading commands failed", "err", err)
	}
}
