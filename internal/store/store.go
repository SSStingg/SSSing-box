package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

// Store is the panel's SQLite database.
type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	ddl := `
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS inbounds(id TEXT PRIMARY KEY, name TEXT NOT NULL, protocol TEXT NOT NULL, port INTEGER NOT NULL, address TEXT NOT NULL, sni TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, config TEXT NOT NULL DEFAULT '{}', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, quota_mode TEXT NOT NULL DEFAULT '', quota_bytes INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS bnodes(id TEXT PRIMARY KEY, name TEXT NOT NULL, protocol TEXT NOT NULL, link TEXT NOT NULL, config TEXT NOT NULL DEFAULT '{}', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS chains(id TEXT PRIMARY KEY, name TEXT NOT NULL, inbound_id TEXT NOT NULL, list TEXT NOT NULL DEFAULT '', mode TEXT NOT NULL DEFAULT '', bnode_id TEXT NOT NULL, routes TEXT NOT NULL DEFAULT '[]', enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS traffic_total(inbound_id TEXT PRIMARY KEY, up INTEGER NOT NULL DEFAULT 0, down INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS traffic_daily(date TEXT NOT NULL, inbound_id TEXT NOT NULL, up INTEGER NOT NULL DEFAULT 0, down INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(date, inbound_id));
CREATE TABLE IF NOT EXISTS cores(name TEXT PRIMARY KEY, version TEXT NOT NULL DEFAULT '', installed INTEGER NOT NULL DEFAULT 0, latest TEXT NOT NULL DEFAULT '', last_check INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_inbounds_port ON inbounds(port);
CREATE INDEX IF NOT EXISTS idx_daily_date ON traffic_daily(date);
`
	if _, err := s.db.Exec(ddl); err != nil {
		return err
	}
	// 老库升级：inbounds 表建于 quota 字段之前时，补两列。
	rows, err := s.db.Query("PRAGMA table_info(inbounds)")
	if err != nil {
		return err
	}
	cols := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull int
		var dflt interface{}
		var pk int
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if !cols["quota_mode"] {
		if _, err := s.db.Exec("ALTER TABLE inbounds ADD COLUMN quota_mode TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	if !cols["quota_bytes"] {
		if _, err := s.db.Exec("ALTER TABLE inbounds ADD COLUMN quota_bytes INTEGER NOT NULL DEFAULT 0"); err != nil {
			return err
		}
	}
	// 老库升级：chains 表补 mode 列与多路分流 routes 列。
	rows2, err := s.db.Query("PRAGMA table_info(chains)")
	if err != nil {
		return err
	}
	chainCols := map[string]bool{}
	for rows2.Next() {
		var cid int
		var name, typ string
		var notnull int
		var dflt interface{}
		var pk int
		if err := rows2.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows2.Close()
			return err
		}
		chainCols[name] = true
	}
	if err := rows2.Err(); err != nil {
		rows2.Close()
		return err
	}
	rows2.Close()
	if !chainCols["mode"] {
		if _, err := s.db.Exec("ALTER TABLE chains ADD COLUMN mode TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	if !chainCols["routes"] {
		if _, err := s.db.Exec("ALTER TABLE chains ADD COLUMN routes TEXT NOT NULL DEFAULT '[]'"); err != nil {
			return err
		}
	}
	return nil
}

// ---- settings ----

func (s *Store) GetSetting(key string) string {
	v, _ := s.GetSettingErr(key)
	return v
}

// GetSettingErr 区分“确实不存在”与“读失败”：main 启动时只有确实不存在
// 才生成新订阅 token，读失败时绝不覆盖旧 token（否则已发出的订阅全失效）。
func (s *Store) GetSettingErr(key string) (string, error) {
	var v string
	err := s.db.QueryRow("SELECT value FROM settings WHERE key=?", key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value)
	return err
}

// ---- users ----

func (s *Store) CreateUser(username, passHash string) error {
	_, err := s.db.Exec("INSERT INTO users(username,pass_hash,created_at) VALUES(?,?,?)", username, passHash, time.Now().Unix())
	return err
}

func (s *Store) GetUser(username string) (passHash string, err error) {
	err = s.db.QueryRow("SELECT pass_hash FROM users WHERE username=?", username).Scan(&passHash)
	return
}

func (s *Store) UserCount() int {
	var n int
	_ = s.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&n)
	return n
}

func (s *Store) UpdatePassword(username, passHash string) error {
	_, err := s.db.Exec("UPDATE users SET pass_hash=? WHERE username=?", passHash, username)
	return err
}

// RenameUser 改账号名。调用方先保证新名不存在；影响 0 行说明旧账号不存在。
func (s *Store) RenameUser(old, new string) error {
	res, err := s.db.Exec("UPDATE users SET username=? WHERE username=?", new, old)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("账号 %s 不存在", old)
	}
	return nil
}

// ListUsers 按创建时间列出全部账号（面板只有一个管理员时就是一个）。
func (s *Store) ListUsers() []string {
	rows, err := s.db.Query("SELECT username FROM users ORDER BY id")
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err == nil {
			out = append(out, u)
		}
	}
	return out
}

// ---- inbounds ----

type Inbound struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Protocol   string `json:"protocol"`
	Port       int    `json:"port"`
	Address    string `json:"address"`
	SNI        string `json:"sni"`
	Enabled    bool   `json:"enabled"`
	Config     string `json:"config"` // protocol-specific JSON (raw)
	CreatedAt  int64  `json:"created_at"`
	UpdatedAt  int64  `json:"updated_at"`
	QuotaMode  string `json:"quota_mode"`  // "" = 不限, "total" = 上下行合计, "down" = 仅下行
	QuotaBytes int64  `json:"quota_bytes"` // 限额字节数（面板 GB = 1024^3）
}

func (s *Store) UpsertInbound(in *Inbound) error {
	en := 0
	if in.Enabled {
		en = 1
	}
	_, err := s.db.Exec(`INSERT INTO inbounds(id,name,protocol,port,address,sni,enabled,config,created_at,updated_at,quota_mode,quota_bytes)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,protocol=excluded.protocol,port=excluded.port,address=excluded.address,sni=excluded.sni,enabled=excluded.enabled,config=excluded.config,updated_at=excluded.updated_at,quota_mode=excluded.quota_mode,quota_bytes=excluded.quota_bytes`,
		in.ID, in.Name, in.Protocol, in.Port, in.Address, in.SNI, en, in.Config, in.CreatedAt, in.UpdatedAt, in.QuotaMode, in.QuotaBytes)
	return err
}

func (s *Store) DeleteInbound(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM inbounds WHERE id=?", id); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM traffic_total WHERE inbound_id=?", id); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM traffic_daily WHERE inbound_id=?", id); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM chains WHERE inbound_id=?", id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetInbound(id string) (*Inbound, error) {
	var in Inbound
	var en int
	err := s.db.QueryRow("SELECT id,name,protocol,port,address,sni,enabled,config,created_at,updated_at,quota_mode,quota_bytes FROM inbounds WHERE id=?", id).Scan(
		&in.ID, &in.Name, &in.Protocol, &in.Port, &in.Address, &in.SNI, &en, &in.Config, &in.CreatedAt, &in.UpdatedAt, &in.QuotaMode, &in.QuotaBytes)
	if err != nil {
		return nil, err
	}
	in.Enabled = en == 1
	return &in, nil
}

func (s *Store) ListInbounds() ([]*Inbound, error) {
	rows, err := s.db.Query("SELECT id,name,protocol,port,address,sni,enabled,config,created_at,updated_at,quota_mode,quota_bytes FROM inbounds ORDER BY created_at ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Inbound
	for rows.Next() {
		var in Inbound
		var en int
		if err := rows.Scan(&in.ID, &in.Name, &in.Protocol, &in.Port, &in.Address, &in.SNI, &en, &in.Config, &in.CreatedAt, &in.UpdatedAt, &in.QuotaMode, &in.QuotaBytes); err != nil {
			return nil, err
		}
		in.Enabled = en == 1
		out = append(out, &in)
	}
	return out, rows.Err()
}

// UDPOnlyProtocol：只走 UDP 的协议。TCP 与 UDP 端口是两套独立编号，
// 这类协议只跟同样走 UDP 的节点抢端口。
func UDPOnlyProtocol(protocol string) bool {
	return protocol == "hy2" || protocol == "tuic" || protocol == "wireguard"
}

// ProtocolTransports：某协议的流量实际走哪些传输层（决定流量统计的 nft 规则）。
// Snell 看似 UDP 协议，实则控制与数据都走 TCP（监听 socket 是 TCP，
// 2026-11-23 实测：3MB 经 TEST-Snell 下行，udp dport 8449 计数纹丝不动），
// 所以 Snell 归 TCP；只有 hy2/tuic/wireguard 是纯 UDP；ss 是 TCP+UDP 双份。
func ProtocolTransports(protocol string) []string {
	switch protocol {
	case "hy2", "tuic", "wireguard":
		return []string{"udp"}
	case "ss":
		return []string{"tcp", "udp"}
	default:
		return []string{"tcp"}
	}
}

// ProtocolsShareTransport 判断两种协议是否共用同一传输层（TCP 或 UDP）。
// 例如 ss 同时监听 TCP+UDP，因此会同时与纯 TCP 和纯 UDP 协议冲突。
func ProtocolsShareTransport(a, b string) bool {
	for _, ta := range ProtocolTransports(a) {
		for _, tb := range ProtocolTransports(b) {
			if ta == tb {
				return true
			}
		}
	}
	return false
}

// PortInUse fail-closed：查不到不等于没占用。库读失败（连接已关、
// 表损坏、扫描出错）时一律按“占用”返回，宁可让建/改节点这一次
// 被拦下报错，也不能放行出两个同端口同传输的入站让 sing-box
// 起不来。旧实现查询出错直接 return false，是 fail-open。
func (s *Store) PortInUse(port int, protocol string, excludeID string) bool {
	if s == nil || s.db == nil {
		return true
	}
	rows, err := s.db.Query("SELECT protocol FROM inbounds WHERE port=? AND id!=?", port, excludeID)
	if err != nil {
		return true
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return true
		}
		if ProtocolsShareTransport(p, protocol) {
			return true
		}
	}
	if err := rows.Err(); err != nil {
		return true
	}
	return false
}

// ---- bnodes (saved outbound nodes for chaining) ----

type BNode struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Protocol  string `json:"protocol"`
	Link      string `json:"link"`
	Config    string `json:"config"` // parsed outbound JSON (raw)
	CreatedAt int64  `json:"created_at"`
}

func (s *Store) UpsertBNode(b *BNode) error {
	_, err := s.db.Exec(`INSERT INTO bnodes(id,name,protocol,link,config,created_at) VALUES(?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name,protocol=excluded.protocol,link=excluded.link,config=excluded.config`,
		b.ID, b.Name, b.Protocol, b.Link, b.Config, b.CreatedAt)
	return err
}

func (s *Store) DeleteBNode(id string) error {
	// B 节点与挂它的链式同一事务：
	// - 全局直通链若指向该 B，整条链删除；
	// - 多路分流链若某个分流组指向该 B，移除该组；若兜底指向该 B，兜底退回直连；
	//   若移除后整条分流链既无剩余分流组也无兜底 B，则整条链一并删除。
	chains, err := s.ListChains()
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM bnodes WHERE id=?", id); err != nil {
		return err
	}
	for _, c := range chains {
		if c.Mode == "direct" {
			if c.BNodeID == id {
				if _, err := tx.Exec("DELETE FROM chains WHERE id=?", c.ID); err != nil {
					return err
				}
			}
			continue
		}
		changed := false
		if c.BNodeID == id {
			c.BNodeID = ""
			changed = true
		}
		kept := make([]ChainRoute, 0, len(c.Routes))
		for _, r := range c.Routes {
			if r.BNodeID == id {
				changed = true
				continue
			}
			kept = append(kept, r)
		}
		if changed {
			if len(kept) == 0 && c.BNodeID == "" {
				if _, err := tx.Exec("DELETE FROM chains WHERE id=?", c.ID); err != nil {
					return err
				}
			} else if len(kept) == 0 && c.BNodeID != "" {
				if _, err := tx.Exec("UPDATE chains SET mode='direct', routes='[]', list='' WHERE id=?", c.ID); err != nil {
					return err
				}
			} else {
				rb, _ := json.Marshal(kept)
				if _, err := tx.Exec("UPDATE chains SET bnode_id=?, routes=?, list='' WHERE id=?", c.BNodeID, string(rb), c.ID); err != nil {
					return err
				}
			}
		}
	}
	return tx.Commit()
}

func (s *Store) GetBNode(id string) (*BNode, error) {
	var b BNode
	err := s.db.QueryRow("SELECT id,name,protocol,link,config,created_at FROM bnodes WHERE id=?", id).Scan(
		&b.ID, &b.Name, &b.Protocol, &b.Link, &b.Config, &b.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &b, nil
}

func (s *Store) ListBNodes() ([]*BNode, error) {
	rows, err := s.db.Query("SELECT id,name,protocol,link,config,created_at FROM bnodes ORDER BY created_at ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*BNode
	for rows.Next() {
		var b BNode
		if err := rows.Scan(&b.ID, &b.Name, &b.Protocol, &b.Link, &b.Config, &b.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &b)
	}
	return out, rows.Err()
}

// ---- chains ----

// ChainRoute 表示多路分流中的一组“指定域名/IP -> 指定 B 节点”。
type ChainRoute struct {
	BNodeID string `json:"bnode_id"`
	List    string `json:"list"` // 一行一个域名/IP/CIDR
}

type Chain struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	InboundID string       `json:"inbound_id"`
	List      string       `json:"list"`     // 兼容旧版单路分流清单
	Mode      string       `json:"mode"`     // "direct" = 全局直通走 BNodeID; "" 或 "split" = 多路分流
	BNodeID   string       `json:"bnode_id"` // direct 模式的落地 B 节点；split 模式的未命中兜底 B 节点（空 = 本机直连）
	Routes    []ChainRoute `json:"routes"`   // split 模式下的多路分流组（B1 / B2 / B3 ...）
	Enabled   bool         `json:"enabled"`
	CreatedAt int64        `json:"created_at"`
}

func (s *Store) UpsertChain(c *Chain) error {
	en := 0
	if c.Enabled {
		en = 1
	}
	routesJSON := "[]"
	if len(c.Routes) > 0 {
		b, _ := json.Marshal(c.Routes)
		routesJSON = string(b)
	}
	_, err := s.db.Exec(`INSERT INTO chains(id,name,inbound_id,list,mode,bnode_id,routes,enabled,created_at) VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name,inbound_id=excluded.inbound_id,list=excluded.list,mode=excluded.mode,bnode_id=excluded.bnode_id,routes=excluded.routes,enabled=excluded.enabled`,
		c.ID, c.Name, c.InboundID, c.List, c.Mode, c.BNodeID, routesJSON, en, c.CreatedAt)
	return err
}

func (s *Store) DeleteChain(id string) error {
	_, err := s.db.Exec("DELETE FROM chains WHERE id=?", id)
	return err
}

func (s *Store) ListChains() ([]*Chain, error) {
	rows, err := s.db.Query("SELECT id,name,inbound_id,list,mode,bnode_id,routes,enabled,created_at FROM chains ORDER BY created_at ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Chain
	for rows.Next() {
		var c Chain
		var en int
		var routesRaw string
		if err := rows.Scan(&c.ID, &c.Name, &c.InboundID, &c.List, &c.Mode, &c.BNodeID, &routesRaw, &en, &c.CreatedAt); err != nil {
			return nil, err
		}
		c.Enabled = en == 1
		if routesRaw != "" {
			if err := json.Unmarshal([]byte(routesRaw), &c.Routes); err != nil {
				return nil, fmt.Errorf("链式 %s（%s）的分流配置已损坏：%w", c.Name, c.ID, err)
			}
		}
		// 向下兼容：老库单路 split 链尚无 routes 数组时，自动升格为第 1 个分流组，兜底为本机直连。
		if c.Mode != "direct" && len(c.Routes) == 0 && c.BNodeID != "" && c.List != "" {
			c.Routes = []ChainRoute{{BNodeID: c.BNodeID, List: c.List}}
			c.BNodeID = ""
		}
		if c.Routes == nil {
			c.Routes = []ChainRoute{}
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

// ---- traffic ----

func (s *Store) AddTraffic(inboundID string, up, down int64) error {
	now := time.Now()
	date := now.Format("2006-01-02")
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO traffic_total(inbound_id,up,down,updated_at) VALUES(?,?,?,?)
		ON CONFLICT(inbound_id) DO UPDATE SET up=up+excluded.up, down=down+excluded.down, updated_at=excluded.updated_at`,
		inboundID, up, down, now.Unix()); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO traffic_daily(date,inbound_id,up,down) VALUES(?,?,?,?)
		ON CONFLICT(date,inbound_id) DO UPDATE SET up=up+excluded.up, down=down+excluded.down`,
		date, inboundID, up, down); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) TotalTraffic() (map[string][2]int64, error) {
	rows, err := s.db.Query("SELECT inbound_id,up,down FROM traffic_total")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][2]int64{}
	for rows.Next() {
		var id string
		var up, down int64
		if err := rows.Scan(&id, &up, &down); err != nil {
			return nil, err
		}
		out[id] = [2]int64{up, down}
	}
	return out, rows.Err()
}

func (s *Store) DailyTraffic(date string) (map[string][2]int64, error) {
	rows, err := s.db.Query("SELECT inbound_id,up,down FROM traffic_daily WHERE date=?", date)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][2]int64{}
	for rows.Next() {
		var id string
		var up, down int64
		if err := rows.Scan(&id, &up, &down); err != nil {
			return nil, err
		}
		out[id] = [2]int64{up, down}
	}
	return out, rows.Err()
}

func (s *Store) ResetTraffic(inboundID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM traffic_total WHERE inbound_id=?", inboundID); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM traffic_daily WHERE inbound_id=?", inboundID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) MonthlyTraffic(yearMonth string) (map[string][2]int64, error) {
	rows, err := s.db.Query("SELECT inbound_id,SUM(up),SUM(down) FROM traffic_daily WHERE substr(date,1,7)=? GROUP BY inbound_id", yearMonth)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][2]int64{}
	for rows.Next() {
		var id string
		var up, down int64
		if err := rows.Scan(&id, &up, &down); err != nil {
			return nil, err
		}
		out[id] = [2]int64{up, down}
	}
	return out, rows.Err()
}

// ---- cores ----

type Core struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Installed bool   `json:"installed"`
	Latest    string `json:"latest"`
	LastCheck int64  `json:"last_check"`
}

func (s *Store) UpsertCore(c *Core) error {
	ins := 0
	if c.Installed {
		ins = 1
	}
	_, err := s.db.Exec(`INSERT INTO cores(name,version,installed,latest,last_check) VALUES(?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET version=excluded.version,installed=excluded.installed,latest=excluded.latest,last_check=excluded.last_check`,
		c.Name, c.Version, ins, c.Latest, c.LastCheck)
	return err
}

func (s *Store) ListCores() ([]*Core, error) {
	rows, err := s.db.Query("SELECT name,version,installed,latest,last_check FROM cores")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Core
	for rows.Next() {
		var c Core
		var ins int
		if err := rows.Scan(&c.Name, &c.Version, &ins, &c.Latest, &c.LastCheck); err != nil {
			return nil, err
		}
		c.Installed = ins == 1
		out = append(out, &c)
	}
	return out, rows.Err()
}

// ---- helpers ----

func MustJSON(v interface{}) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func JSONErr(err error) string { return fmt.Sprintf("%v", err) }
