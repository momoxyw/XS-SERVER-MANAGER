# XS-SERVER-MANAGER
none
curl -fsSL https://raw.githubusercontent.com/momoxyw/XS-SERVER-MANAGER/main/scripts/install.sh | sudo bash










go test ./... && GOOS=linux GOARCH=amd64 go build -o /tmp/proxy-mgr ./cmd/proxy-mgr
