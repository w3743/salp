package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	corehost "github.com/easytier/easytier/easytier-go"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	host, err := corehost.New(ctx, corehost.Options{LogWriter: os.Stderr})
	if err != nil {
		fmt.Println("host:", err)
		return
	}
	defer host.Close(context.Background())
	relays := os.Getenv("SALP_PROBE_RELAYS")
	if relays == "" {
		relays = "tcp://public.easytier.top:11010,tcp://public.easytier.cn:11010"
	}
	toml := "ipv4 = \"100.75.251.200/10\"\n" +
		"\n[network_identity]\nnetwork_name = \"salp-public-v1\"\nnetwork_secret = \"\"\n"
	for _, r := range strings.Split(relays, ",") {
		r = strings.TrimSpace(r)
		if r != "" {
			toml += "\n[[peer]]\nuri = \"" + r + "\"\n"
		}
	}
	toml += "\n[flags]\nenable_encryption = true\n"
	inst, err := host.CreateInstanceTOML(ctx, "salp-public-v1", "", toml)
	if err != nil {
		fmt.Println("create:", err)
		return
	}
	if err := inst.Start(ctx); err != nil {
		fmt.Println("start:", err)
		return
	}
	fmt.Println("started; state:", inst.State(), "id:", inst.ID())
	go func() {
		for ev := range inst.Events() {
			fmt.Printf("EVENT: %+v\n", ev)
		}
	}()
	time.Sleep(12 * time.Second)
	fmt.Println("state after 12s:", inst.State())
	ln, err := inst.Listen("tcp4", "0.0.0.0:8811")
	fmt.Println("listen 8811:", ln != nil, err)
	if ln != nil {
		go func() {
			for {
				conn, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				fmt.Println("ACCEPT:", conn.RemoteAddr())
				conn.Close()
			}
		}()
	}
	c, derr := inst.Dial(ctx, "tcp4", "100.74.69.113:8810")
	fmt.Println("dial C3743:8810:", c != nil, derr)
	if c != nil {
		defer c.Close()
		msg := "{\"kind\":\"salp-public-group-v1\",\"peer_id\":\"probe1234567890abcdef\",\"fabric_ipv4\":\"100.75.251.200\",\"peers\":[],\"sent_at\":0}\n"
		if _, werr := c.Write([]byte(msg)); werr != nil {
			fmt.Println("write:", werr)
		}
		buf := make([]byte, 8192)
		c.SetReadDeadline(time.Now().Add(6 * time.Second))
		n, rerr := c.Read(buf)
		fmt.Printf("read: n=%d err=%v data=%q\n", n, rerr, string(buf[:max(0, min(n, 300))]))
	}
	time.Sleep(5 * time.Second)
}
