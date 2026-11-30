package helpers

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tc_mysql "github.com/testcontainers/testcontainers-go/modules/mysql"
	tc_postgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
	gormmysql "gorm.io/driver/mysql"
	gormpostgres "gorm.io/driver/postgres"
	gormsqlite "gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// server is one shared database server (a container, or the one TEST_*_URL points at) that hands out a fresh
// database per call, so a package starts each engine once instead of once per test.
type server struct {
	once     sync.Once
	err      error
	admin    *gorm.DB
	dsn      func(dbName string) string
	dialect  func(dsn string) gorm.Dialector
	quote    func(name string) string
	dbType   DatabaseType
	skipNote string
}

var (
	pgServer    = &server{dbType: DBTypePostgres, quote: func(n string) string { return `"` + n + `"` }}
	mysqlServer = &server{dbType: DBTypeMySQL, quote: func(n string) string { return "`" + n + "`" }}
)

// OpenIsolatedDB returns a *gorm.DB on a brand new, private database of the requested engine, opened with cfg
// (nil = defaults, quiet logger). PostgreSQL and MySQL share one server per test binary: the engine is
// started on first use (or taken from TEST_POSTGRES_URL / TEST_MYSQL_URL, which must be allowed to CREATE
// DATABASE), every call creates its own database and drops it on cleanup. The test is skipped under
// `go test -short` and when Docker is unavailable, like the other multi-database helpers.
func OpenIsolatedDB(t *testing.T, dbType DatabaseType, cfg *gorm.Config) *gorm.DB {
	t.Helper()
	if cfg == nil {
		cfg = &gorm.Config{}
	}
	if cfg.Logger == nil {
		cfg.Logger = gormlogger.Discard
	}

	// Step 1: SQLite is a private in-memory database
	if dbType == DBTypeSQLite {
		dsn := fmt.Sprintf("file:iso_%s?mode=memory&cache=shared", uuid.NewString())
		db, err := gorm.Open(gormsqlite.Open(dsn), cfg)
		require.NoError(t, err)
		sqlDB, _ := db.DB()
		t.Cleanup(func() { _ = sqlDB.Close() })
		return db
	}

	// Step 2: the server engines are heavy; -short skips them
	if testing.Short() {
		t.Skipf("skipping %s in -short mode", dbType)
	}
	var s *server
	switch dbType {
	case DBTypePostgres:
		s = pgServer
	case DBTypeMySQL:
		s = mysqlServer
	default:
		t.Fatalf("unsupported database type: %s", dbType)
	}
	s.once.Do(func() { s.err = s.start() })
	if s.err != nil {
		t.Skipf("skipping %s tests: %v", dbType, s.err)
	}

	// Step 3: create a private database and connect to it
	name := "t_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	require.NoError(t, s.admin.Exec("CREATE DATABASE "+s.quote(name)).Error)
	db, err := gorm.Open(s.dialect(s.dsn(name)), cfg)
	require.NoError(t, err)
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
		_ = s.admin.Exec("DROP DATABASE " + s.quote(name)).Error
	})
	return db
}

// start brings the engine up once: from the environment override or a container.
func (s *server) start() error {
	ctx := context.Background()
	quiet := &gorm.Config{Logger: gormlogger.Discard}
	switch s.dbType {
	case DBTypePostgres:
		s.dialect = func(dsn string) gorm.Dialector { return gormpostgres.Open(dsn) }
		adminDSN := os.Getenv("TEST_POSTGRES_URL")
		if adminDSN != "" {
			// the override is a postgres:// URL; other databases are the same URL with another path
			u, err := url.Parse(adminDSN)
			if err != nil {
				return err
			}
			s.dsn = func(name string) string { c := *u; c.Path = "/" + name; return c.String() }
		} else {
			c, err := tc_postgres.Run(ctx, "postgres:15-alpine",
				tc_postgres.WithDatabase("testdb"), tc_postgres.WithUsername("testuser"), tc_postgres.WithPassword("testpass"),
				testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(60*time.Second)))
			if err != nil {
				return fmt.Errorf("docker/testcontainers unavailable: %w", err)
			}
			host, err := c.Host(ctx)
			if err != nil {
				return err
			}
			port, err := c.MappedPort(ctx, "5432/tcp")
			if err != nil {
				return err
			}
			s.dsn = func(name string) string {
				return fmt.Sprintf("host=%s port=%s user=testuser password=testpass dbname=%s sslmode=disable", host, port.Port(), name)
			}
			adminDSN = s.dsn("testdb")
		}
		var err error
		s.admin, err = gorm.Open(gormpostgres.Open(adminDSN), quiet)
		return err
	default:
		s.dialect = func(dsn string) gorm.Dialector { return gormmysql.Open(dsn) }
		adminDSN := os.Getenv("TEST_MYSQL_URL")
		if adminDSN != "" {
			cfg, err := mysql.ParseDSN(adminDSN)
			if err != nil {
				return err
			}
			cfg.ParseTime = true
			s.dsn = func(name string) string { c := cfg.Clone(); c.DBName = name; return c.FormatDSN() }
			adminDSN = cfg.FormatDSN()
		} else {
			c, err := tc_mysql.Run(ctx, "mysql:8.0",
				tc_mysql.WithDatabase("testdb"), tc_mysql.WithUsername("testuser"), tc_mysql.WithPassword("testpass"),
				testcontainers.WithWaitStrategy(wait.ForLog("port: 3306  MySQL Community Server").WithStartupTimeout(120*time.Second)))
			if err != nil {
				return fmt.Errorf("docker/testcontainers unavailable: %w", err)
			}
			host, err := c.Host(ctx)
			if err != nil {
				return err
			}
			port, err := c.MappedPort(ctx, "3306/tcp")
			if err != nil {
				return err
			}
			// root may create databases; the module gives root the same password as the user
			s.dsn = func(name string) string {
				return fmt.Sprintf("root:testpass@tcp(%s:%s)/%s?parseTime=true&charset=utf8mb4", host, port.Port(), name)
			}
			adminDSN = s.dsn("testdb")
		}
		var err error
		s.admin, err = gorm.Open(gormmysql.Open(adminDSN), quiet)
		return err
	}
}
