package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/host"
	"github.com/shirou/gopsutil/v3/mem"
	psnet "github.com/shirou/gopsutil/v3/net"
)

type ReportData struct {
	NodeID    string  `json:"node_id"`
	IPv4      string  `json:"ipv4"`
	IPv6      string  `json:"ipv6"`
	CPUUsage  float64 `json:"cpu_usage"`
	MemUsage  float64 `json:"mem_usage"`
	DiskUsage float64 `json:"disk_usage"`
	NetIn     uint64  `json:"net_in"`
	NetOut    uint64  `json:"net_out"`
	Uptime    uint64  `json:"uptime"`
}

var (
	// 全局缓存 IP，避免每 5 秒高频请求外网接口
	cachedIPv4 string
	cachedIPv6 string
)

// ======================= 新增/修改的 ID 持久化逻辑 =======================

// 获取跨平台兼容的 ID 文件绝对路径
func getIDFilePath() string {
	// 获取当前执行程序（exe/binary）所在的绝对目录
	exePath, err := os.Executable()
	if err == nil {
		dir := filepath.Dir(exePath)
		// 保存在与主程序同级的目录下
		return filepath.Join(dir, "tz-agent.id")
	}

	// 兜底方案：根据系统分流
	if filepath.Separator == '\\' {
		return "C:\\tz-agent\\tz-agent.id" // Windows 兜底
	}
	return "/home/agent/tz-agent.id"       // Linux 兜底
}

func readIDLocally() (string, error) {
	idFile := getIDFilePath()
	b, err := os.ReadFile(idFile)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func saveIDLocally(id string) error {
	idFile := getIDFilePath()
	// 确保父目录存在（防止路径不存在时写入报错）
	dir := filepath.Dir(idFile)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	return os.WriteFile(idFile, []byte(id), 0644)
}

func getOrGenerateNodeID(providedID string) string {
	// 1. 如果命令行传了 -id，优先使用并尝试保存到本地（作为固化）
	if providedID != "" {
		if err := saveIDLocally(providedID); err == nil {
			fmt.Printf("[+] 已通过命令行指定并固化节点 ID: %s\n", providedID)
		}
		return providedID
	}

	// 2. 尝试从本地持久化文件中读取历史 ID
	if savedID, err := readIDLocally(); err == nil && savedID != "" {
		fmt.Printf("[+] 成功加载本地固化节点 ID: %s\n", savedID)
		return savedID
	}

	// 3. 本地没有历史 ID，则全新生成一个
	randBytes := make([]byte, 4)
	rand.Read(randBytes)
	newID := "Node-" + hex.EncodeToString(randBytes)

	// 4. 写入本地文件固化
	if err := saveIDLocally(newID); err != nil {
		fmt.Printf("[-] 警告: 无法保存节点 ID 到本地文件: %v，重启后可能会变化\n", err)
	} else {
		fmt.Printf("[+] 已自动生成并固化新节点 ID: %s\n", newID)
	}

	return newID
}
// =========================================================================

// 1. 本地网卡兜底读取逻辑 (当外部 API 失败时作为备用)
func getSystemIPsFallback() (string, string) {
	var ipv4, ipv6 string
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", ""
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			ipStr := ipnet.IP.String()
			if strings.Contains(ipStr, "/") {
				ipStr = strings.Split(ipStr, "/")[0]
			}
			if ipnet.IP.To4() != nil {
				if ipv4 == "" {
					ipv4 = ipStr
				}
			} else if ipnet.IP.To16() != nil {
				if ipv6 == "" && !strings.HasPrefix(ipStr, "fe80") {
					ipv6 = ipStr
				}
			}
		}
	}
	return ipv4, ipv6
}

// 2. 通用外部公网 IP 探测 (传入支持 v4 或 v6 专属的接口 URL)
func fetchExternalIP(apiURL string) string {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(apiURL)
	if err == nil {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		ip := strings.TrimSpace(string(body))
		// 校验拿到的结果是不是一个合法的 IP
		if net.ParseIP(ip) != nil {
			return ip
		}
	}
	return ""
}

// 3. 终极双栈探测逻辑
func updateIPs() {
	// 主力方案：无论 VPS 提供商是谁，直接通过外部接口拉取真实的双栈出口 IP
	pubV4 := fetchExternalIP("https://api4.ipify.org") // 纯 v4 接口
	pubV6 := fetchExternalIP("https://api6.ipify.org") // 纯 v6 接口

	// 兜底方案：读取本地网卡信息
	locV4, locV6 := getSystemIPsFallback()

	// 智能判定：优先使用外部 API 拿到的真实公网 IP，拿不到再用本地网卡 IP
	if pubV4 != "" {
		cachedIPv4 = pubV4
	} else {
		cachedIPv4 = locV4
	}

	if pubV6 != "" {
		cachedIPv6 = pubV6
	} else {
		cachedIPv6 = locV6
	}
}

func main() {
	nodeIDPtr := flag.String("id", "", "Node ID (留空则自动生成)")
	serverURLPtr := flag.String("server", "", "Server Report URL")
	flag.Parse()

	nodeID := getOrGenerateNodeID(*nodeIDPtr)
	serverURL := *serverURLPtr

	if serverURL == "" {
		serverURL = os.Getenv("TZ_SERVER_URL")
	}
	if serverURL == "" {
		fmt.Println("错误: 必须指定 -server 参数")
		os.Exit(1)
	}

	fmt.Printf("探针启动 | 机器标识: %s | 上报至: %s\n", nodeID, serverURL)

	// 启动时强制执行一次 IP 探测
	updateIPs()
	
	// 启动后台定时任务：每 1 小时重新校准一次公网 IP (适配动态 IP 机器)
	go func() {
		for {
			time.Sleep(1 * time.Hour)
			updateIPs()
		}
	}()

	var lastNetIn, lastNetOut uint64
	for {
		// 1. CPU
		cpuPercent, _ := cpu.Percent(time.Second, false)
		var cpuVal float64
		if len(cpuPercent) > 0 {
			cpuVal = cpuPercent[0]
		}

		// 2. Mem
		m, _ := mem.VirtualMemory()
		memVal := m.UsedPercent

		// 3. Disk
		d, _ := disk.Usage("/")
		diskVal := d.UsedPercent

		// 4. Network
		netIO, _ := psnet.IOCounters(false)
		var currentNetIn, currentNetOut uint64
		if len(netIO) > 0 {
			currentNetIn = netIO[0].BytesRecv
			currentNetOut = netIO[0].BytesSent
		}

		var speedIn, speedOut uint64
		if lastNetIn > 0 {
			speedIn = (currentNetIn - lastNetIn) / 5
			speedOut = (currentNetOut - lastNetOut) / 5
		}
		lastNetIn = currentNetIn
		lastNetOut = currentNetOut

		// 5. Uptime
		sysUptime, _ := host.Uptime()

		// 组装数据并发送 (使用已缓存的最精准 IP)
		data := ReportData{
			NodeID:    nodeID,
			IPv4:      cachedIPv4,
			IPv6:      cachedIPv6,
			CPUUsage:  cpuVal,
			MemUsage:  memVal,
			DiskUsage: diskVal,
			NetIn:     speedIn,
			NetOut:    speedOut,
			Uptime:    sysUptime,
		}

		jsonData, _ := json.Marshal(data)
		resp, err := http.Post(serverURL, "application/json", bytes.NewBuffer(jsonData))
		if err == nil {
			resp.Body.Close()
		}

		time.Sleep(4 * time.Second)
	}
}
