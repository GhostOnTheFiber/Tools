{
  description = "Volturi Greenfield Runtime";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs {
          inherit system;
          config.allowUnfree = true;
        };

      in
      {
        devShells.default = pkgs.mkShell {
          buildInputs = with pkgs; [
            # AI tooling
            claude-code
            codex
           ];

          env.LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath [
            pkgs.stdenv.cc.cc.lib
            pkgs.zlib
            pkgs.openssl
          ];

          env.OPENSSL_DIR = "${pkgs.openssl.dev}";

          shellHook = ''
            echo "Volturi dev shell ready"
            echo "  Rust: $(rustc --version)"
          '';
        };

        packages.default = pkgs.hello;
      }
    );
}
