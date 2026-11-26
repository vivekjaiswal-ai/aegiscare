Synthetic fixture databases only.

startupWhite.db and startupBlack.db contain fixture names created by
scripts/make-fixtures.sh so the Startup Optimize recommendation pipeline can be
exercised end to end. They are not copies of, or derived from, the databases in
reference/asc/Database. The shipped files stay read-only in reference/ and are
never touched by fixture tooling.
