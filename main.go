// Command hlko-server is the account server for HLKO.
//
// It implements the account/login endpoints the launcher expects (username +
// password + TOTP) and stores each account's wrapped vault key and encrypted
// server records in PocketBase's SQLite database.
package main

import (
	"log"
	"os"

	"github.com/pocketbase/pocketbase"

	"github.com/saumyadip/fc-launcher/server/internal/app"
)

func main() {
	dataDir := os.Getenv("HLKO_DATA_DIR")
	if dataDir == "" {
		dataDir = "./pb_data"
	}

	pb := pocketbase.NewWithConfig(pocketbase.Config{
		DefaultDataDir:       dataDir,
		DefaultEncryptionEnv: "HLKO_ENCRYPTION_KEY",
	})
	app.Register(pb)

	if err := pb.Start(); err != nil {
		log.Fatal(err)
	}
}
