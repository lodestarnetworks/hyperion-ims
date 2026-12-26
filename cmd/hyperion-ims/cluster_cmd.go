package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"lodestarnetworks.co.uk/hyperion-ims/internal/cluster"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

const checkpointUsage = `
With the service stopped:

  cluster checkpoint -config FILE [-full]       rewrite the replicated state in full,
                                                as earlier versions read it (before
                                                going back to one)
`

// runClusterCommand runs "hyperion-ims cluster ...": the commands on the
// node's files while its service is stopped here, the others in
// runCluster.
func runClusterCommand(args []string) {
	if len(args) == 0 {
		args = []string{"help"}
	}
	switch args[0] {
	case "checkpoint":
		runCheckpoint(args[1:])
	case "-h", "-help", "--help", "help":
		fmt.Print(clusterUsage)
		fmt.Print(checkpointUsage)
	default:
		runCluster(args)
	}
}

// clusterAfterFlags runs "hyperion-ims -config FILE cluster ...", the
// configuration given before the command, which would otherwise start the
// service and leave the command undone. It reports whether it ran one.
func clusterAfterFlags(path string) bool {
	if flag.Arg(0) != "cluster" {
		return false
	}
	args := flag.Args()[1:]
	if len(args) > 0 {
		// A -config after the command still wins.
		args = append([]string{args[0], "-config", path}, args[1:]...)
	}
	runClusterCommand(args)
	return true
}

// runCheckpoint writes a full checkpoint of the replicated state, which a
// node of an earlier version needs to start with every item: the service
// writes one only when it stops cleanly.
func runCheckpoint(args []string) {
	fset := flag.NewFlagSet("cluster checkpoint", flag.ExitOnError)
	path := fset.String("config", envOr("HIMS_CONFIG", "/etc/hyperion-ims/hyperion-ims.yaml"), "configuration file")
	full := fset.Bool("full", true, "hold every item, large ones included (the only kind written here)")
	_ = fset.Parse(args)
	if !*full {
		die(errors.New("cluster checkpoint writes full checkpoints only"))
	}
	cfg, err := config.Load(*path)
	if err != nil {
		die(err)
	}
	lock, err := lockInstance(cfg.Data.Dir)
	if errors.Is(err, errInstanceRunning) {
		die(fmt.Errorf("%w: stop it first (systemctl stop hyperion-ims)", err))
	}
	if err != nil {
		die(err)
	}
	defer lock.Close()
	dir := cfg.ClusterDir()
	uid, gid, owned := ownerOf(filepath.Join(dir, "replica.json"), dir)
	out, err := cluster.WriteFullCheckpoint(dir)
	if err != nil {
		die(err)
	}
	if owned {
		if err := chownState(dir, uid, gid); err != nil {
			fmt.Fprintln(os.Stderr, "warning: the checkpoint's owner not restored:", err)
		}
	}
	fmt.Printf("Replicated state rewritten in full in %s: %d items, %d of them large (voicemail, greetings, fax documents).\n", out.Path, out.Items, out.Large)
	for _, p := range out.Problems {
		fmt.Println("warning:", p)
	}
	fmt.Println("An earlier version of hyperion-ims can start from it (\"files\":true in the file).")
}

// ownerOf is the owner of the first of paths that exists, when this
// command runs as root and it is another user: the files it writes are
// given back to that user, who runs the service.
func ownerOf(paths ...string) (uid, gid int, ok bool) {
	if os.Geteuid() != 0 {
		return 0, 0, false
	}
	for _, p := range paths {
		if info, err := os.Lstat(p); err == nil {
			if st, isSys := info.Sys().(*syscall.Stat_t); isSys {
				return int(st.Uid), int(st.Gid), st.Uid != 0
			}
			return 0, 0, false
		}
	}
	return 0, 0, false
}

// lchown changes a file's owner without following a symbolic link; tests
// replace it to see which paths would change hands.
var lchown = os.Lchown

// chownState gives the checkpoint and the large items' files to uid:gid.
// It runs as root in a directory the service user can write to, so it never
// follows a symbolic link: one planted there would otherwise hand that user
// whatever file the link names.
func chownState(dir string, uid, gid int) error {
	err := lchown(filepath.Join(dir, "replica.json"), uid, gid)
	large := filepath.Join(dir, "replica.large")
	walkErr := filepath.WalkDir(large, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if t := d.Type(); t&fs.ModeSymlink != 0 || !(t.IsRegular() || t.IsDir()) {
			return nil
		}
		return lchown(p, uid, gid)
	})
	if errors.Is(walkErr, fs.ErrNotExist) {
		walkErr = nil
	}
	return errors.Join(err, walkErr)
}
