package trap

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/betulaydurmuss/lurelab/internal/session"
)

// weakPairs open the fake shell at once; anything else on the third try.
var weakPairs = map[string]bool{
	"root:root": true, "root:123456": true, "root:password": true, "admin:admin": true,
	"pi:raspberry": true, "ubnt:ubnt": true, "user:user": true, "root:toor": true,
}

func telnet(c *conn) {
	c.write("\xff\xfb\x01\xff\xfb\x03\xff\xfd\x1f\r\nUbuntu 20.04.6 LTS\r\n")
	for try := 1; try <= 3; try++ {
		c.write(c.opt.Hostname + " login: ")
		user, err := c.line()
		if err != nil {
			return
		}
		c.write("Password: ")
		pass, err := c.line()
		if err != nil {
			return
		}
		ok := weakPairs[user+":"+pass] || try == 3
		c.event(session.Event{Kind: session.Login, User: user, Pass: pass, OK: ok})
		if ok {
			shell(c, user)
			return
		}
		c.write("\r\nLogin incorrect\r\n")
	}
}

func shell(c *conn, user string) {
	if user == "" {
		user = "root"
	}
	c.write("\r\nWelcome to Ubuntu 20.04.6 LTS (GNU/Linux 5.4.0-169-generic x86_64)\r\n\r\n")
	for {
		prompt := user + "@" + c.opt.Hostname + ":~$ "
		if user == "root" {
			prompt = "root@" + c.opt.Hostname + ":~# "
		}
		c.write(prompt)
		line, err := c.line()
		if err != nil {
			return
		}
		if line == "" {
			continue
		}
		c.event(session.Event{Kind: session.Command, Text: line})
		if out, done := fakeOutput(line, user, c.opt.Hostname); done {
			c.write(out)
			return
		} else if out != "" {
			c.write(out)
		}
	}
}

// fakeOutput answers the first command of a line. It never runs anything.
func fakeOutput(line, user, host string) (string, bool) {
	first := strings.Fields(strings.NewReplacer(";", " ", "&&", " ", "|", " ").Replace(line))
	if len(first) == 0 {
		return "", false
	}
	switch first[0] {
	case "exit", "logout", "quit":
		return "logout\r\n", true
	case "uname":
		return "Linux " + host + " 5.4.0-169-generic #187-Ubuntu SMP Thu Nov 23 14:52:28 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux\r\n", false
	case "whoami":
		return user + "\r\n", false
	case "id":
		if user == "root" {
			return "uid=0(root) gid=0(root) groups=0(root)\r\n", false
		}
		return "uid=1000(" + user + ") gid=1000(" + user + ") groups=1000(" + user + "),27(sudo)\r\n", false
	case "pwd":
		return "/root\r\n", false
	case "ls":
		return "snap\r\n", false
	case "nproc":
		return "2\r\n", false
	case "cat":
		if strings.Contains(line, "cpuinfo") {
			return "processor\t: 0\r\nmodel name\t: Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz\r\n", false
		}
		return "", false
	case "wget", "curl":
		return "Resolving failed: Temporary failure in name resolution.\r\n", false
	case "cd", "chmod", "echo", "export", "history", "rm", "mkdir":
		return "", false
	}
	return first[0] + ": command not found\r\n", false
}

func sshTrap(c *conn) {
	c.write("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.9\r\n")
	ident, err := c.line()
	if err != nil {
		return
	}
	c.event(session.Event{Kind: session.ClientInfo, Text: ident})
	// The key exchange that follows is binary; read it to keep the visitor
	// on the line, but record only how much arrived.
	buf := make([]byte, 4096)
	for {
		n, err := c.r.Read(buf)
		c.read += n
		c.s.Count(n)
		if err != nil || c.read > c.opt.MaxBytes {
			return
		}
	}
}

func httpTrap(c *conn) {
	for range 20 {
		reqLine, err := c.line()
		if err != nil || reqLine == "" {
			return
		}
		parts := strings.Fields(reqLine)
		if len(parts) < 2 {
			return
		}
		method, path := parts[0], parts[1]
		var agent string
		var headers []string
		length := 0
		for range 64 {
			h, err := c.line()
			if err != nil {
				return
			}
			if h == "" {
				break
			}
			k, v, _ := strings.Cut(h, ":")
			v = strings.TrimSpace(v)
			switch strings.ToLower(k) {
			case "user-agent":
				agent = v
			case "content-length":
				length, _ = strconv.Atoi(v)
			case "host", "accept", "accept-encoding", "connection", "accept-language":
			default:
				headers = append(headers, h)
			}
		}
		body := ""
		if length > 0 {
			length = min(length, 8<<10)
			b := make([]byte, length)
			n, _ := io.ReadFull(c.r, b)
			c.read += n
			c.s.Count(n)
			body = printable(string(b[:n]))
		}
		text := strings.Join(headers, "\n")
		if body != "" {
			text = strings.TrimSpace(text + "\n" + body)
		}
		c.event(session.Event{Kind: session.Request, Method: method, Path: path, Agent: agent, Text: text})
		status, page := "404 Not Found", "<h1>Not Found</h1>"
		switch {
		case path == "/" || strings.HasPrefix(path, "/index"):
			status, page = "200 OK", `<html><head><title>Admin login</title></head><body><form method="post" action="/login"><input name="user"><input name="pass" type="password"><button>Sign in</button></form></body></html>`
		case strings.HasPrefix(path, "/wp-login.php"):
			status, page = "200 OK", `<html><head><title>Log In &lsaquo; Blog &#8212; WordPress</title></head><body class="login"><form name="loginform" method="post"></form></body></html>`
		case path == "/login" && method == "POST":
			status, page = "401 Unauthorized", "<h1>Invalid credentials</h1>"
		}
		c.write(fmt.Sprintf("HTTP/1.1 %s\r\nServer: Apache/2.4.41 (Ubuntu)\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n%s", status, len(page), page))
	}
}

func redisTrap(c *conn) {
	for {
		args, err := c.resp()
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		c.event(session.Event{Kind: session.Command, Text: strings.Join(args, " ")})
		switch strings.ToUpper(args[0]) {
		case "PING":
			c.write("+PONG\r\n")
		case "INFO":
			info := "# Server\r\nredis_version:5.0.7\r\nos:Linux 5.4.0-169-generic x86_64\r\narch_bits:64\r\nrole:master\r\n"
			c.write(fmt.Sprintf("$%d\r\n%s\r\n", len(info), info))
		case "CONFIG":
			if len(args) > 1 && strings.EqualFold(args[1], "GET") {
				c.write("*0\r\n")
			} else {
				c.write("+OK\r\n")
			}
		case "SET", "SLAVEOF", "REPLICAOF", "SAVE", "BGSAVE", "FLUSHALL", "FLUSHDB", "AUTH", "SELECT":
			c.write("+OK\r\n")
		case "GET":
			c.write("$-1\r\n")
		case "KEYS", "SCAN":
			c.write("*0\r\n")
		case "MODULE":
			c.write("-ERR Error loading the extension. Please check the server logs.\r\n")
		case "QUIT":
			c.write("+OK\r\n")
			return
		default:
			c.write(fmt.Sprintf("-ERR unknown command '%s'\r\n", args[0]))
		}
	}
}

// resp reads one Redis command: an inline line or a RESP array.
func (c *conn) resp() ([]string, error) {
	first, err := c.line()
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(first, "*") {
		return strings.Fields(first), nil
	}
	n, err := strconv.Atoi(first[1:])
	if err != nil || n < 0 || n > 64 {
		return nil, fmt.Errorf("bad array header %q", first)
	}
	args := make([]string, 0, n)
	for range n {
		if _, err := c.line(); err != nil { // $len
			return nil, err
		}
		v, err := c.line()
		if err != nil {
			return nil, err
		}
		args = append(args, v)
	}
	return args, nil
}

func ftpTrap(c *conn) {
	c.write("220 (vsFTPd 3.0.3)\r\n")
	user, tries, loggedIn := "", 0, false
	for {
		line, err := c.line()
		if err != nil {
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		verb = strings.ToUpper(verb)
		switch verb {
		case "USER":
			user = arg
			c.write("331 Please specify the password.\r\n")
		case "PASS":
			tries++
			loggedIn = user == "anonymous" || user == "ftp" || weakPairs[user+":"+arg] || tries >= 2
			c.event(session.Event{Kind: session.Login, User: user, Pass: arg, OK: loggedIn})
			if loggedIn {
				c.write("230 Login successful.\r\n")
			} else {
				c.write("530 Login incorrect.\r\n")
			}
		case "STOR", "APPE", "STOU":
			c.event(session.Event{Kind: session.Upload, Text: line})
			c.write("425 Use PORT or PASV first.\r\n")
		case "QUIT":
			c.write("221 Goodbye.\r\n")
			return
		default:
			c.event(session.Event{Kind: session.Command, Text: line})
			switch {
			case !loggedIn:
				c.write("530 Please login with USER and PASS.\r\n")
			case verb == "SYST":
				c.write("215 UNIX Type: L8\r\n")
			case verb == "PWD":
				c.write("257 \"/\" is the current directory\r\n")
			case verb == "LIST", verb == "RETR", verb == "NLST":
				c.write("425 Use PORT or PASV first.\r\n")
			default:
				c.write("500 Unknown command.\r\n")
			}
		}
	}
}
