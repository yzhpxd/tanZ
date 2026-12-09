#!/bin/bash
# Tanzheng 探针自动化部署工具
# 基于 GitHub Releases 发布 (绕过 API 限流自动获取最新版)

exec 0</dev/tty
RED='\033[0;31m'; GREEN='\033[0;32m'; PLAIN='\033[0m'

if [ "$EUID" -ne 0 ]; then echo -e "${RED}请使用 root 权限运行！${PLAIN}"; exit 1; fi

# ==========================================
# 自动获取 GitHub 最新 Release 版本号 (免 API 限流)
# ==========================================
echo -e "${GREEN}[*] 正在连接 GitHub 获取最新版本信息...${PLAIN}"
VERSION=$(curl -sI https://github.com/yzhpxd/tanZ/releases/latest | grep -i '^location:' | awk -F'/' '{print $NF}' | tr -d '\r')

if [ -z "$VERSION" ]; then
    echo -e "${RED}[-] 获取最新版本号失败！请检查网络是否通畅。${PLAIN}"
    exit 1
fi

echo -e "${GREEN}[+] 成功获取最新版本: ${VERSION}${PLAIN}"
BASE_URL="https://github.com/yzhpxd/tanZ/releases/download/$VERSION"

echo -e "${GREEN}======================================${PLAIN}"
echo -e "  Tanzheng 探针自动化部署工具"
echo -e "${GREEN}======================================${PLAIN}"
echo "1. 安装主控服务端 (Server)"
echo "2. 安装被控客户端 (Agent)"
echo "3. 升级主控服务端 (Update Server)"
echo "4. 升级被控客户端 (Update Agent)"
read -p "请选择操作 [1/2/3/4]: " choice

# ==========================================
# 核心升级：更严谨的系统架构判断
# ==========================================
ARCH=$(uname -m)
if [ "$ARCH" == "x86_64" ]; then
    BIN_ARCH="amd64"
    AGENT_BIN="tz-agent-linux-amd64"
elif [ "$ARCH" == "aarch64" ] || [ "$ARCH" == "arm64" ]; then
    BIN_ARCH="arm64"
    AGENT_BIN="tz-agent-linux-arm64"
else
    echo -e "${RED}暂不支持的系统架构: $ARCH${PLAIN}"
    exit 1
fi

# --- 1. 安装服务端 ---
if [ "$choice" == "1" ]; then
    INSTALL_DIR="/home/mynetzheng"
    mkdir -p $INSTALL_DIR
    
    echo -e "${GREEN}[-] 正在检测并下载服务端 ($BIN_ARCH 架构)...${PLAIN}"
    wget -qO $INSTALL_DIR/tz-server "$BASE_URL/tz-server-$BIN_ARCH"
    chmod +x $INSTALL_DIR/tz-server
    
    cat > /etc/systemd/system/tz-server.service <<EOF
[Unit]
Description=Tanzheng Server
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=$INSTALL_DIR
ExecStart=$INSTALL_DIR/tz-server
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload && systemctl enable --now tz-server
    echo -e "${GREEN}[+] 服务端 ($BIN_ARCH) 安装成功！${PLAIN}"

# --- 2. 安装客户端 ---
elif [ "$choice" == "2" ]; then
    read -p "请输入主控域名 (例如 v.666200.xyz 即可): " RAW_INPUT
    
    if [ -z "$RAW_INPUT" ]; then
        echo -e "${RED}[-] 域名不能为空！${PLAIN}"
        exit 1
    fi

    # 智能清洗与地址补全逻辑
    CLEAN_URL=$(echo "$RAW_INPUT" | sed -e 's|^http://||' -e 's|^https://||')
    CLEAN_URL=$(echo "$CLEAN_URL" | sed -e 's|/report/*$||' -e 's|/*$||')
    SERVER_URL="https://${CLEAN_URL}/report"
    
    echo -e "${GREEN}[*] 自动解析并补全上报接口为: ${SERVER_URL}${PLAIN}"
    
    INSTALL_DIR="/home/agent"
    
    echo -e "${GREEN}[-] 正在清理旧版本与残留配置...${PLAIN}"
    systemctl stop tz-agent 2>/dev/null
    systemctl disable tz-agent 2>/dev/null
    rm -f /etc/systemd/system/tz-agent.service
    systemctl daemon-reload
    
    # 【修复重点】：避免删掉整个文件夹，只删除执行文件，保留 tz-agent.id
    mkdir -p $INSTALL_DIR
    rm -f $INSTALL_DIR/tz-agent
    
    if ! id -u monitor &>/dev/null; then
        echo -e "${GREEN}[-] 正在创建低权限专用用户 monitor...${PLAIN}"
        useradd -m -s /sbin/nologin monitor
    fi
    
    echo -e "${GREEN}[-] 正在从 GitHub 下载客户端 ($BIN_ARCH 架构)...${PLAIN}"
    wget -qO $INSTALL_DIR/tz-agent "$BASE_URL/$AGENT_BIN"
    chmod +x $INSTALL_DIR/tz-agent
    
    chown -R monitor:monitor $INSTALL_DIR
    
    echo -e "${GREEN}[-] 正在配置 Systemd 开机自启服务...${PLAIN}"
    cat > /etc/systemd/system/tz-agent.service <<EOF
[Unit]
Description=Tanzheng Agent
After=network.target

[Service]
Type=simple
User=monitor
Group=monitor
WorkingDirectory=$INSTALL_DIR
ExecStart=$INSTALL_DIR/tz-agent -server "$SERVER_URL"
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload && systemctl enable --now tz-agent
    
    if systemctl is-active --quiet tz-agent; then
        echo -e "${GREEN}[+] ==========================================${PLAIN}"
        echo -e "${GREEN}[+] 探针客户端安装成功！${PLAIN}"
        echo -e "${GREEN}[+] 运行模式: monitor (安全低权限模式)${PLAIN}"
        echo -e "${GREEN}[+] ==========================================${PLAIN}"
    else
        echo -e "${RED}[-] 启动失败，请运行 'journalctl -u tz-agent -n 20' 检查报错。${PLAIN}"
    fi

# --- 3. 升级服务端 ---
elif [ "$choice" == "3" ]; then
    INSTALL_DIR="/home/mynetzheng"
    if [ ! -f "/etc/systemd/system/tz-server.service" ]; then
        echo -e "${RED}[-] 未检测到服务端配置，请先选择 1 进行全新安装！${PLAIN}"
        exit 1
    fi
    
    echo -e "${GREEN}[-] 正在停止服务端运行...${PLAIN}"
    systemctl stop tz-server
    
    echo -e "${GREEN}[-] 正在从 GitHub 下载最新服务端 ($BIN_ARCH 架构)...${PLAIN}"
    wget -qO $INSTALL_DIR/tz-server "$BASE_URL/tz-server-$BIN_ARCH"
    chmod +x $INSTALL_DIR/tz-server
    
    echo -e "${GREEN}[-] 正在启动服务端...${PLAIN}"
    systemctl restart tz-server
    
    if systemctl is-active --quiet tz-server; then
        echo -e "${GREEN}[+] ==========================================${PLAIN}"
        echo -e "${GREEN}[+] 服务端 ($BIN_ARCH) 升级成功并已自动重启！${PLAIN}"
        echo -e "${GREEN}[+] 当前版本已更新为: $VERSION${PLAIN}"
        echo -e "${GREEN}[+] ==========================================${PLAIN}"
    else
        echo -e "${RED}[-] 服务端重启失败，请检查日志。${PLAIN}"
    fi

# --- 4. 升级客户端 ---
elif [ "$choice" == "4" ]; then
    INSTALL_DIR="/home/agent"
    if [ ! -f "/etc/systemd/system/tz-agent.service" ]; then
        echo -e "${RED}[-] 未检测到客户端配置，请先选择 2 进行全新安装！${PLAIN}"
        exit 1
    fi
    
    echo -e "${GREEN}[-] 正在停止探针客户端运行...${PLAIN}"
    systemctl stop tz-agent
    
    echo -e "${GREEN}[-] 正在从 GitHub 下载最新客户端 ($BIN_ARCH 架构)...${PLAIN}"
    wget -qO $INSTALL_DIR/tz-agent "$BASE_URL/$AGENT_BIN"
    chmod +x $INSTALL_DIR/tz-agent
    
    # 关键：升级后必须确保新下载的文件仍然属于 monitor 用户
    chown -R monitor:monitor $INSTALL_DIR
    
    echo -e "${GREEN}[-] 正在启动探针客户端...${PLAIN}"
    systemctl restart tz-agent
    
    if systemctl is-active --quiet tz-agent; then
        echo -e "${GREEN}[+] ==========================================${PLAIN}"
        echo -e "${GREEN}[+] 探针客户端升级成功并已自动重启！${PLAIN}"
        echo -e "${GREEN}[+] 当前版本已更新为: $VERSION${PLAIN}"
        echo -e "${GREEN}[+] ==========================================${PLAIN}"
    else
        echo -e "${RED}[-] 客户端重启失败，请运行 'journalctl -u tz-agent -n 20' 检查。${PLAIN}"
    fi

else
    echo -e "${RED}[-] 无效输入。${PLAIN}"
fi
