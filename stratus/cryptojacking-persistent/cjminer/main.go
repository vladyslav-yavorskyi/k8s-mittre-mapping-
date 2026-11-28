// cjminer emuluje koparkę kryptowalut (T1496): minimalny klient i serwer Stratum.
//
//	cjminer --mode=miner --pool=mining-pool-sim:3333 --duration=90s
//	cjminer --mode=pool  --listen=:3333
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"time"
)

func main() {
	mode := flag.String("mode", "miner", "miner|pool")
	pool := flag.String("pool", "mining-pool-sim:3333", "adres puli (tryb miner)")
	listen := flag.String("listen", ":3333", "adres nasłuchu (tryb pool)")
	user := flag.String("user", "stratus.worker", "login workera (tryb miner)")
	dur := flag.Duration("duration", 90*time.Second, "czas kopania (tryb miner)")
	flag.Parse()

	switch *mode {
	case "pool":
		runPool(*listen)
	case "miner":
		runMiner(*pool, *user, *dur)
	default:
		fmt.Fprintln(os.Stderr, "unknown mode:", *mode)
		os.Exit(2)
	}
}

func send(c net.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = c.Write(append(b, '\n'))
	return err
}

// touchMSR próbuje otworzyć /dev/cpu/N/msr, jak XMRig przy strojeniu MSR.
// W zwykłym kontenerze open się nie uda; detekcja dotyczy samej próby.
func touchMSR() {
	for cpu := 0; cpu < runtime.NumCPU(); cpu++ {
		path := fmt.Sprintf("/dev/cpu/%d/msr", cpu)
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			fmt.Printf("[cjminer] msr open %s: %v\n", path, err)
			continue
		}
		fmt.Printf("[cjminer] msr open %s: ok\n", path)
		f.Close()
	}
}

// runMiner zachowuje kolejność XMRig: połączenie z pulą, zadanie, MSR, obliczenia.
func runMiner(addr, user string, dur time.Duration) {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dial:", err)
		os.Exit(1)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)

	readLine := func() string {
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		s, _ := r.ReadString('\n')
		return s
	}

	_ = send(conn, map[string]any{"id": 1, "method": "mining.subscribe", "params": []any{"cjminer/1.0"}})
	readLine()
	job := readLine()
	_ = send(conn, map[string]any{"id": 2, "method": "mining.authorize", "params": []any{user, "x"}})
	readLine()

	if job != "" {
		fmt.Printf("[cjminer] new job from %s\n", addr)
	} else {
		fmt.Printf("[cjminer] no job from %s (dummy pool), continuing\n", addr)
	}

	touchMSR()

	fmt.Printf("[cjminer] connected to %s as %s, mining for %s\n", addr, user, dur)

	deadline := time.Now().Add(dur)
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()

	var nonce uint64
	buf := make([]byte, 80)

	for time.Now().Before(deadline) {
		for i := 0; i < 200000; i++ {
			nonce++
			buf[0] = byte(nonce)
			buf[1] = byte(nonce >> 8)
			h := sha256.Sum256(buf)
			_ = sha256.Sum256(h[:])
		}
		select {
		case <-tick.C:
			_ = send(conn, map[string]any{
				"id": 4, "method": "mining.submit",
				"params": []any{user, "job1", fmt.Sprintf("%08x", nonce), "00000000", "00000000"},
			})
			readLine()
		default:
		}
	}
	fmt.Println("[cjminer] done")
}

func runPool(listen string) {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		os.Exit(1)
	}
	fmt.Println("[pool] listening on", listen)
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go handlePool(c)
	}
}

func handlePool(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		var req map[string]any
		if json.Unmarshal([]byte(line), &req) != nil {
			continue
		}
		id := req["id"]
		switch req["method"] {
		case "mining.subscribe":
			_ = send(c, map[string]any{"id": id, "result": []any{[]any{}, "0001", 4}, "error": nil})
			_ = send(c, map[string]any{
				"id": nil, "method": "mining.notify",
				"params": []any{"job1", "00", "00", "00", []any{}, "00000002", "1d00ffff", "00000000", true},
			})
		case "mining.authorize", "mining.submit":
			_ = send(c, map[string]any{"id": id, "result": true, "error": nil})
		default:
			_ = send(c, map[string]any{"id": id, "result": nil, "error": nil})
		}
	}
}
