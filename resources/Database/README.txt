ASC-RS does not bundle or redistribute IObit database files (*.db, *.dbd).
The rebuild generates its own original rule data at runtime or ships small
text rule sets authored for this project.

For local compatibility testing, `stage-resources --from-install` may link
files from your own installation into resources/local/. That directory is
git-ignored and excluded by `xtask package`.
