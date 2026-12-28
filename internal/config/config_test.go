package config

import "testing"

func TestValidate(t *testing.T) {
	ok := Config{DataDir: "/var/lib/x", Listen: "127.0.0.1:8787"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, listen := range []string{"localhost:9000", "[::1]:9000"} {
		c := ok
		c.Listen = listen
		if err := c.Validate(); err != nil {
			t.Errorf("%s should be allowed: %v", listen, err)
		}
	}
	for _, listen := range []string{"0.0.0.0:8787", ":8787", "10.0.0.5:8787", "nonsense", "127.0.0.1:0", "127.0.0.1:99999"} {
		c := ok
		c.Listen = listen
		if err := c.Validate(); err == nil {
			t.Errorf("%s should be rejected", listen)
		}
	}
	c := ok
	c.Listen, c.AllowPublic = "0.0.0.0:8787", true
	if err := c.Validate(); err != nil {
		t.Fatalf("HLKO_ALLOW_PUBLIC must allow a public address: %v", err)
	}
	if (Config{DataDir: "relative", Listen: DefaultListen}).Validate() == nil {
		t.Fatal("relative data dir must be rejected")
	}
}

func TestFinishAndPort(t *testing.T) {
	c := Config{DataDir: "/d", Listen: "127.0.0.1:9001"}
	c.Finish()
	if c.DBPath != "/d/hlko-server.db" || c.LogPath != "/d/hlko-server.log" || c.Port() != "9001" {
		t.Fatalf("%+v %s", c, c.Port())
	}
}
