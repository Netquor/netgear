package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

const passwordEnv = "NETGEAR_PASSWORD"

// resolvePassword returns the switch password. The precedence is deliberate:
// an explicit flag wins, then the environment, then an interactive prompt. No
// password is ever written to disk or included in output.
func resolvePassword(flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	if v := os.Getenv(passwordEnv); v != "" {
		return v, nil
	}
	return promptPassword(os.Stdin, os.Stderr)
}

// promptPassword reads a line from stdin with echo disabled when the host has
// a working stty. If echo cannot be disabled, it reads anyway: the alternative
// is refusing to run on a terminal that does not have stty.
func promptPassword(stdin io.Reader, stderr io.Writer) (string, error) {
	fmt.Fprintf(stderr, "Password for switch (%s or --password): ", passwordEnv)
	restore := disableEcho(stderr)
	line, err := bufio.NewReader(stdin).ReadString('\n')
	restore()
	fmt.Fprintln(stderr)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	pw := strings.TrimRight(line, "\r\n")
	if pw == "" {
		return "", errors.New("no password supplied")
	}
	return pw, nil
}

// disableEcho turns off terminal echo for the duration of one line. It returns
// a function that always restores the terminal, including on error paths.
func disableEcho(stderr io.Writer) func() {
	if fi, err := os.Stdin.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return func() {}
	}
	if err := exec.Command("stty", "-echo").Run(); err != nil {
		fmt.Fprintln(stderr, "(warning: cannot disable echo)")
		return func() {}
	}
	return func() {
		_ = exec.Command("stty", "echo").Run()
	}
}
