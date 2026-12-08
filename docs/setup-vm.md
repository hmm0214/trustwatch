# Dựng VM cho TrustWatch

## 1. Tạo VM (VMware Workstation)
- ISO: Ubuntu Server 24.04 LTS.
- Cấu hình: 4 vCPU, **8 GB RAM** khi phát triển (10 GB khi đo hiệu năng, và không chạy VM nào khác cùng lúc), đĩa 60 GB thin.
- Network: **NAT (VMnet8)**.
- Khi cài: chọn OpenSSH server, user `tw`.
- Trước khi bật VM, kiểm tra máy host còn đủ RAM trống (dung lượng RAM của VM + khoảng 3 GB).

## 2. Cài Docker Engine (không dùng Docker Desktop)
```bash
sudo apt update && sudo apt install -y ca-certificates curl git make
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable" | sudo tee /etc/apt/sources.list.d/docker.list
sudo apt update && sudo apt install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
sudo usermod -aG docker $USER && newgrp docker
docker run --rm hello-world
```

## 3. Lấy code và chạy
```bash
# repo private: chạy `gh auth login` (hoặc dùng PAT) trên VM trước
git clone https://github.com/hmm0214/trustwatch.git && cd trustwatch
make up && make test
```

## 4. Truy cập từ máy host
Thêm dòng sau vào `C:\Windows\System32\drivers\etc\hosts` (cần quyền admin):
```
<IP-VM>  app.tw.lab kc.tw.lab
```
- Keycloak admin: http://kc.tw.lab:8080 (thông tin đăng nhập trong `.env`)
- API qua PEP: http://app.tw.lab/api/public/info

## 5. Snapshot
Chụp snapshot `clean-docker` sau bước 2. Đến tháng 03 sẽ dùng snapshot này để kiểm tra khả năng tái lập (`git clone && make up` từ VM sạch).
