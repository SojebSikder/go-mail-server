package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"text/tabwriter"
	"time"

	"sojebsikder/go-smtp-server/internal/config"
	"sojebsikder/go-smtp-server/internal/mta"
	"sojebsikder/go-smtp-server/internal/store"
)

// adminCommands are the operator commands that work on the database.
var adminCommands = map[string]func(cfg *config.Config, st *store.Store, args []string) error{
	"useradd":       cmdUserAdd,
	"passwd":        cmdPasswd,
	"userdel":       cmdUserDel,
	"users":         cmdUsers,
	"admin":         cmdAdmin,
	"queue":         cmdQueue,
	"domains":       cmdDomains,
	"domain-add":    cmdDomainAdd,
	"domain-del":    cmdDomainDel,
	"domain-verify": cmdDomainVerify,
	"orgs":          cmdOrgs,
	"org-set":       cmdOrgSet,
	"org-del":       cmdOrgDel,
	"dkim-record":   cmdDKIMRecord,
}

// parseArgs parses flags that may appear before or after positional args.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func cmdUserAdd(_ *config.Config, st *store.Store, args []string) error {
	fs := flag.NewFlagSet("useradd", flag.ContinueOnError)
	admin := fs.Bool("admin", false, "grant organization admin rights")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	addr, pw, err := addrAndPassword(pos)
	if err != nil {
		return err
	}
	u, err := st.CreateUser(addr, pw, true)
	if err != nil {
		return err
	}
	if *admin {
		if err := st.SetAdmin(u.ID, true); err != nil {
			return err
		}
	}
	fmt.Println("created", u.Address)
	return nil
}

func cmdPasswd(_ *config.Config, st *store.Store, args []string) error {
	addr, pw, err := addrAndPassword(args)
	if err != nil {
		return err
	}
	if err := st.SetPassword(addr, pw); err != nil {
		return err
	}
	fmt.Println("password changed for", st.NormalizeAddress(addr))
	return nil
}

func cmdUserDel(_ *config.Config, st *store.Store, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: smail userdel <address>")
	}
	if err := st.DeleteUser(args[0]); err != nil {
		return err
	}
	fmt.Println("deleted", st.NormalizeAddress(args[0]))
	return nil
}

func cmdUsers(_ *config.Config, st *store.Store, _ []string) error {
	users, err := st.ListUsers()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ADDRESS\tROLE\tUSED\tCREATED")
	for _, u := range users {
		role := "member"
		if u.IsAdmin {
			role = "admin"
		}
		used, _ := st.UsageBytes(u.ID)
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\n", u.Address, role, used, u.CreatedAt.Format(time.DateOnly))
	}
	return tw.Flush()
}

func cmdAdmin(_ *config.Config, st *store.Store, args []string) error {
	fs := flag.NewFlagSet("admin", flag.ContinueOnError)
	revoke := fs.Bool("revoke", false, "revoke admin rights")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: smail admin <address> [--revoke]")
	}
	u, err := st.GetUserByAddress(pos[0])
	if err != nil {
		return err
	}
	if err := st.SetAdmin(u.ID, !*revoke); err != nil {
		return err
	}
	if *revoke {
		fmt.Println("revoked admin rights of", u.Address)
	} else {
		fmt.Println(u.Address, "is now an admin of its organization")
	}
	return nil
}

func cmdQueue(_ *config.Config, st *store.Store, _ []string) error {
	q, err := st.ListQueued()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tFROM\tTO\tATTEMPTS\tNEXT\tLAST ERROR")
	for _, m := range q {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%d\t%s\t%s\n", m.ID, m.Sender, m.Recipient, m.Attempts,
			m.NextAttemptAt.Format(time.DateTime), m.LastError)
	}
	return tw.Flush()
}

func cmdDomains(_ *config.Config, st *store.Store, _ []string) error {
	doms, err := st.ListAllDomains()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "DOMAIN\tORG\tSTATUS\tACCOUNTS\tCREATED")
	for _, d := range doms {
		status := "pending"
		if d.Verified() {
			status = "verified"
		}
		n, _ := st.CountDomainUsers(d.ID)
		fmt.Fprintf(tw, "%s\t%d\t%s\t%d\t%s\n", d.Name, d.OrgID, status, n, d.CreatedAt.Format(time.DateOnly))
	}
	return tw.Flush()
}

// cmdDomainAdd adds a verified domain, to an existing organization or to a
// new one named after the domain.
func cmdDomainAdd(_ *config.Config, st *store.Store, args []string) error {
	fs := flag.NewFlagSet("domain-add", flag.ContinueOnError)
	orgID := fs.Uint("org", 0, "organization id (default: create a new organization)")
	orgName := fs.String("name", "", "name of the new organization (default: the domain)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: smail domain-add <domain> [--org ID | --name ORGNAME]")
	}
	name, err := store.NormalizeDomain(pos[0])
	if err != nil {
		return err
	}
	id := *orgID
	if id == 0 {
		if *orgName == "" {
			*orgName = name
		}
		org, err := st.CreateOrganization(*orgName)
		if err != nil {
			return err
		}
		id = org.ID
	}
	d, err := st.AddDomain(id, name, true)
	if err != nil {
		if *orgID == 0 {
			_ = st.DeleteOrganization(id)
		}
		return err
	}
	fmt.Printf("added %s to organization %d\n", d.Name, d.OrgID)
	return nil
}

func cmdDomainDel(_ *config.Config, st *store.Store, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: smail domain-del <domain>")
	}
	d, err := st.GetDomain(args[0])
	if err != nil {
		return err
	}
	if err := st.DeleteDomain(d.ID); err != nil {
		return err
	}
	fmt.Println("deleted", d.Name, "with all its accounts and mail")
	return nil
}

func cmdDomainVerify(_ *config.Config, st *store.Store, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: smail domain-verify <domain>")
	}
	d, err := st.GetDomain(args[0])
	if err != nil {
		return err
	}
	if err := st.MarkDomainVerified(d.ID); err != nil {
		return err
	}
	fmt.Println(d.Name, "marked as verified")
	return nil
}

func limitStr(n int64) string {
	if n == 0 {
		return "unlimited"
	}
	return strconv.FormatInt(n, 10)
}

func cmdOrgs(_ *config.Config, st *store.Store, _ []string) error {
	orgs, err := st.ListOrganizations()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tDOMAINS\tACCOUNTS\tMAX DOMAINS\tMAX ACCOUNTS\tQUOTA\tSTATUS")
	for _, o := range orgs {
		doms, _ := st.ListDomains(o.ID)
		users, _ := st.ListOrgUsers(o.ID)
		status := "active"
		if o.Suspended {
			status = "suspended"
		}
		fmt.Fprintf(tw, "%d\t%s\t%d\t%d\t%s\t%s\t%s\t%s\n", o.ID, o.Name, len(doms), len(users),
			limitStr(int64(o.MaxDomains)), limitStr(int64(o.MaxUsers)), limitStr(o.QuotaBytes), status)
	}
	return tw.Flush()
}

func cmdOrgSet(_ *config.Config, st *store.Store, args []string) error {
	fs := flag.NewFlagSet("org-set", flag.ContinueOnError)
	name := fs.String("name", "", "rename the organization")
	maxDomains := fs.Int("max-domains", -1, "maximum domains (0 = unlimited)")
	maxUsers := fs.Int("max-users", -1, "maximum accounts (0 = unlimited)")
	quota := fs.Int64("quota", -1, "default mailbox quota in bytes (0 = unlimited)")
	suspend := fs.Bool("suspend", false, "suspend: block logins and mail")
	unsuspend := fs.Bool("unsuspend", false, "lift a suspension")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: smail org-set <org-id> [--name N] [--max-domains N] [--max-users N] [--quota BYTES] [--suspend|--unsuspend]")
	}
	id, err := strconv.ParseUint(pos[0], 10, 64)
	if err != nil {
		return fmt.Errorf("invalid organization id %q", pos[0])
	}
	o, err := st.GetOrganization(uint(id))
	if err != nil {
		return err
	}
	if *name != "" {
		o.Name = *name
	}
	if *maxDomains >= 0 {
		o.MaxDomains = *maxDomains
	}
	if *maxUsers >= 0 {
		o.MaxUsers = *maxUsers
	}
	if *quota >= 0 {
		o.QuotaBytes = *quota
	}
	if *suspend {
		o.Suspended = true
	}
	if *unsuspend {
		o.Suspended = false
	}
	if err := st.UpdateOrganization(o); err != nil {
		return err
	}
	fmt.Printf("organization %d updated\n", o.ID)
	return nil
}

func cmdOrgDel(_ *config.Config, st *store.Store, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: smail org-del <org-id>")
	}
	id, err := strconv.ParseUint(args[0], 10, 64)
	if err != nil {
		return fmt.Errorf("invalid organization id %q", args[0])
	}
	if _, err := st.GetOrganization(uint(id)); err != nil {
		return err
	}
	if err := st.DeleteOrganization(uint(id)); err != nil {
		return err
	}
	fmt.Printf("deleted organization %d with all its domains, accounts and mail\n", id)
	return nil
}

// cmdDKIMRecord prints the DKIM record of a domain (default: the primary
// domain), generating its key if it has none yet.
func cmdDKIMRecord(cfg *config.Config, st *store.Store, args []string) error {
	domain := cfg.Domain
	if len(args) > 0 {
		domain = args[0]
	}
	if domain == "" {
		return errors.New("usage: smail dkim-record <domain>")
	}
	agent, err := mta.New(cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return err
	}
	s, err := agent.SignerFor(domain)
	if err != nil {
		return err
	}
	rec, err := s.PublicRecord()
	if err != nil {
		return err
	}
	printDKIM(s.Selector, s.Domain, rec)
	return nil
}

func printDKIM(selector, domain, rec string) {
	fmt.Printf("Publish this TXT record:\n\n  %s._domainkey.%s  IN TXT  \"%s\"\n\n", selector, domain, rec)
	fmt.Println("Long values must be split into 255-character strings by most DNS providers' UIs automatically.")
}
