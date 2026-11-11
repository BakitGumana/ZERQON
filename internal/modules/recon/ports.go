package recon

import (
	"context"
	"fmt"
	"net"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// Ports runs a TCP-connect scan over common ports.
type Ports struct{}

func (Ports) Name() string       { return "ports" }
func (Ports) MinMode() core.Mode { return core.ModePassive }

func (Ports) Phase() int { return 0 }

var commonPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995,
	1433, 1521, 2222, 3000, 3306, 3389, 5000, 5432, 5900, 6379,
	8000, 8080, 8081, 8443, 8888, 9000, 9200, 27017,
}

func (Ports) Run(ctx context.Context, mc *core.ModuleContext) error {
	host, err := core.NormalizeHost(mc.Settings.Target)
	if err != nil {
		return err
	}
	timeout := time.Duration(mc.Settings.Timeout * float64(time.Second) / 2)
	if timeout < 2*time.Second {
		timeout = 2 * time.Second
	}

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(mc.Settings.Concurrency * 4)
	open := 0
	var mu = make(chan struct{}, 1)
	for _, p := range commonPorts {
		p := p
		g.Go(func() error {
			d := net.Dialer{Timeout: timeout}
			conn, err := d.DialContext(gctx, "tcp", fmt.Sprintf("%s:%d", host, p))
			if err != nil {
				return nil
			}
			conn.Close()
			mu <- struct{}{}
			open++
			_ = mc.AddAsset(gctx, core.Asset{
				Value:     fmt.Sprintf("%s:%d", host, p),
				AssetType: "port",
				Metadata:  map[string]string{"port": fmt.Sprint(p)},
			})
			<-mu
			return nil
		})
	}
	_ = g.Wait()
	mc.Logf("open ports: %d", open)
	return nil
}
