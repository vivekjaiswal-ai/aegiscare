ASC-RS does not bundle or redistribute IObit skin DLLs.
The GUI draws its default theme when no skin is present.

For local testing against your own installation, run:

  cargo run -p xtask -- stage-resources --from-install "<installed copy>"

That materialises user-owned files under resources/local/ (git-ignored and
never packaged). Point ASC_INSTALL_DIR at the installed copy to load skins
directly without copying anything.
