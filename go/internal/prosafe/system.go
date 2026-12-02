package prosafe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

// PageReboot is the device reboot page.
const PageReboot = "/base/system/sys_reset.html"

// Reboot asks the switch to restart. Unsaved changes are lost: the device
// boots the configuration that was last written with Save.
//
// The reply may not arrive, because the device can drop the connection while
// it shuts down. A transport error after the request was sent is treated as a
// successful request and left to WaitReady to settle.
func (d *Driver) Reboot(ctx context.Context) error {
	page, err := d.Session.Get(ctx, PageReboot)
	if err != nil {
		return err
	}
	form := page.Form(0)
	if form == nil || !form.Has("CBox_2") {
		return fmt.Errorf("prosafe: %s does not look like the reboot form (session expired?)", PageReboot)
	}
	values := form.Values()
	values.Set("CBox_2", "0")
	values.Set("submt", ApplyValue)
	_, err = d.Session.Submit(ctx, PageReboot, values)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// WaitReady polls the login page until the device answers again or the timeout
// expires. The session may be gone after a reboot; this only needs HTTP.
func (d *Driver) WaitReady(ctx context.Context, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	deadline := time.Now().Add(timeout)
	var last error
	for {
		page, err := d.Session.Get(ctx, "/base/main_login.html")
		if err == nil && page != nil && page.Status == 200 {
			return nil
		}
		last = err
		if time.Now().After(deadline) {
			break
		}
		if err := sleepCtx(ctx, 2*time.Second); err != nil {
			return err
		}
	}
	if last != nil {
		return fmt.Errorf("prosafe: device did not answer within %s: %w", timeout, last)
	}
	return fmt.Errorf("prosafe: device did not answer within %s", timeout)
}

// LoginAgain discards the old cookie state and opens a fresh session. Call it
// after a reboot before the first write.
func (d *Driver) LoginAgain(ctx context.Context) error {
	return d.Session.Login(ctx)
}
