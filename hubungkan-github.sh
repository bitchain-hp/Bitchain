#!/bin/bash
echo "========================================="
echo "  Hubungkan & Push ke GitHub Bitchain"
echo "  Target: https://bitchain-hp.github.io/Bitchain/"
echo "========================================="

if [ ! -d ".git" ]; then
  git init
  git branch -M main
fi

git remote remove origin 2>/dev/null
git remote add origin https://github.com/bitchain-hp/Bitchain.git

git add index.html README.txt
git commit -m "Update Bit (BIT) Web Miner & Node Sync"
git push -u origin main --force

echo "Selesai! Cek di: https://bitchain-hp.github.io/Bitchain/"
