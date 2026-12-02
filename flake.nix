{
  description = "cmlq: the mail queue family. Today the spool watchdog, the second line for the inbound spooler. Deployed through nixmail.";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      lib = nixpkgs.lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAll = f: lib.genAttrs systems (s: f s nixpkgs.legacyPackages.${s});

      # Only the program sources: docs and CI edits do not rebuild the package.
      src = lib.fileset.toSource {
        root = ./spool-watchdog;
        fileset = ./spool-watchdog;
      };

      # stdlib-only Python: the package is the script, with its interpreter in the shebang.
      package =
        pkgs:
        pkgs.runCommand "cmlq"
          {
            nativeBuildInputs = [ pkgs.python3 ];
            meta = {
              description = "Mail spool watchdog: alarms through ntfy when the inbound spool stalls";
              license = lib.licenses.lgpl3Plus;
              mainProgram = "cmlq-spool-watchdog";
            };
          }
          ''
            install -Dm755 ${src}/watchdog.py $out/bin/cmlq-spool-watchdog
            patchShebangs $out/bin
            install -Dm644 ${./COPYING} $out/share/licenses/cmlq/COPYING
            install -Dm644 ${./COPYING.LESSER} $out/share/licenses/cmlq/COPYING.LESSER
          '';
    in
    {
      packages = forAll (
        _: pkgs: {
          default = package pkgs;
          cmlq = package pkgs;
        }
      );

      checks = forAll (
        _: pkgs: {
          spool-watchdog-tests =
            pkgs.runCommand "cmlq-test-spool-watchdog" { nativeBuildInputs = [ pkgs.python3 ]; }
              ''
                cp -r ${src}/. ./work
                chmod -R u+w ./work
                cd ./work
                export HOME=$PWD
                set -o pipefail
                python3 -m unittest discover -p 'test_*.py' -v 2>&1 | tee ./log
                echo "--- spool-watchdog suite passed ---" >> ./log
                cp ./log $out
              '';
        }
      );

      formatter = forAll (_: pkgs: pkgs.nixfmt-rfc-style);
    };
}
