package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

const clusterUsage = `hyperion-ims cluster: run Hyperion IMS on several servers as one IMS

  cluster init   -config FILE [-name CLUSTER]   start a cluster on this node
  cluster token  -config FILE [-ttl 24h]        make a one-time join token (on a node holding the authority)
  cluster join   -config FILE -token TOKEN      join this node to a cluster
  cluster status -config FILE                   show this node's cluster files

The node's name and site come from node.name and node.site; the
certificates go in cluster.dir (default <data.dir>/cluster). See
docs/CLUSTER.md.
`

func runCluster(args []string) {
	if len(args) == 0 || args[0] == "-h" || args[0] == "help" {
		fmt.Print(clusterUsage)
		return
	}
	cmd := args[0]
	fs := flag.NewFlagSet("cluster "+cmd, flag.ExitOnError)
	path := fs.String("config", envOr("HIMS_CONFIG", "/etc/hyperion-ims/hyperion-ims.yaml"), "configuration file")
	name := fs.String("name", "hyperion", "cluster name (init)")
	ttl := fs.Duration("ttl", 24*time.Hour, "how long the token is valid (token)")
	tok := fs.String("token", "", "join token (join)")
	_ = fs.Parse(args[1:])
	cfg, err := config.Load(*path)
	if err != nil {
		die(err)
	}
	dir := cfg.ClusterDir()
	node := cfg.Node.Name
	listen := cfg.Cluster.Listen
	if listen == "" {
		listen = "<this node's address>:7946"
	}
	switch cmd {
	case "init":
		if err := cluster.Init(dir, *name, node); err != nil {
			die(err)
		}
		fmt.Printf("Cluster %q created in %s; this node is %s.\n\n", *name, dir, node)
		fmt.Println("Keep a copy of ca-key.pem somewhere safe: nodes holding it can admit others.")
		fmt.Printf("\nEnable it in %s and restart:\n\n", *path)
		fmt.Printf("cluster:\n  enabled: true\n  listen: %q\n  pools:\n    scscf: scscf.%s\n", listen, cfg.IMS.Domain)
	case "token":
		addr := cfg.Cluster.Advertise
		if addr == "" {
			addr = cfg.Cluster.Listen
		}
		t, err := cluster.NewToken(dir, addr, *ttl)
		if err != nil {
			die(err)
		}
		fmt.Printf("Join token (one use, valid for %s):\n\n%s\n\nOn the new node:\n\n  hyperion-ims cluster join -config %s -token %s\n", ttl.String(), t, "/etc/hyperion-ims/hyperion-ims.yaml", t)
	case "join":
		if *tok == "" {
			die(fmt.Errorf("-token is required"))
		}
		if cfg.Node.Site == "" {
			die(fmt.Errorf("set node.site in %s first (nodes prefer others at their own site)", *path))
		}
		in, err := cluster.Join(dir, node, *tok, 20*time.Second)
		if err != nil {
			die(err)
		}
		fmt.Printf("Joined cluster %q as %s.\n\nEnable it in %s and restart:\n\n", in.Name, node, *path)
		fmt.Printf("cluster:\n  enabled: true\n  listen: %q\n  peers: [%s]\n", listen, quoteAll(in.Peers))
	case "status":
		in, err := cluster.ReadInfo(dir)
		if err != nil {
			die(fmt.Errorf("no cluster in %s (%v)", dir, err))
		}
		_, caErr := os.Stat(dir + "/ca-key.pem")
		fmt.Printf("cluster   %s\nnode      %s (site %s)\ndirectory %s\nenabled   %v\nadmits    %v\n", in.Name, node, cfg.Node.Site, dir, cfg.Cluster.Enabled, caErr == nil)
		fmt.Println("\nThe live view of every node is on the console's Cluster page (GET /api/v1/cluster).")
	default:
		fmt.Print(clusterUsage)
		os.Exit(2)
	}
}

func quoteAll(ss []string) string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = fmt.Sprintf("%q", s)
	}
	return strings.Join(out, ", ")
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "hyperion-ims:", err)
	os.Exit(1)
}
