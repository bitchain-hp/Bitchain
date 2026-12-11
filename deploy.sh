#!/bin/bash
echo "========================================="
echo "  Menjalankan Node Server Bit (BIT)"
echo "========================================="
if [ ! -d "node_modules" ]; then
  echo "[1/3] Menginstal dependensi Node.js..."
  npm install
fi

echo "[2/3] Menjalankan server Bit (BIT) di port 3000..."
node server.js &
SERVER_PID=$!
sleep 2

echo "[3/3] Membuka Cloudflare Tunnel..."
echo "Salin URL https://....trycloudflare.com dan tempel di Node URL pada aplikasi!"
cloudflared tunnel --url http://localhost:3000

kill $SERVER_PID 2>/dev/null
