{
  description = "oi - a coding agent in one native binary";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f:
        nixpkgs.lib.genAttrs supportedSystems (system:
          f {
            inherit system;
            pkgs = nixpkgs.legacyPackages.${system};
          });

      zon = builtins.readFile ./build.zig.zon;
      versionMatch = builtins.match ".*\\.version = \"([^\"]+)\".*" zon;
      version = if versionMatch != null then builtins.head versionMatch else "dev";
    in
    {
      packages = forAllSystems ({ pkgs, ... }:
        let
          zigPkg = pkgs.zig_0_17 or pkgs.zig;
        in
        {
          oi = pkgs.stdenv.mkDerivation {
            pname = "oi";
            inherit version;

            src = pkgs.lib.cleanSource ./.;

            nativeBuildInputs = [ zigPkg ];

            dontConfigure = true;

            buildPhase = ''
              runHook preBuild
              export ZIG_GLOBAL_CACHE_DIR="$TMPDIR/zig-cache"
              export ZIG_LOCAL_CACHE_DIR="$TMPDIR/zig-local-cache"
              zig build -Doptimize=small -Dversion=${version}
              runHook postBuild
            '';

            doCheck = true;
            checkPhase = ''
              runHook preCheck
              export ZIG_GLOBAL_CACHE_DIR="$TMPDIR/zig-cache"
              export ZIG_LOCAL_CACHE_DIR="$TMPDIR/zig-local-cache"
              zig build test
              runHook postCheck
            '';

            installPhase = ''
              runHook preInstall
              export ZIG_GLOBAL_CACHE_DIR="$TMPDIR/zig-cache"
              export ZIG_LOCAL_CACHE_DIR="$TMPDIR/zig-local-cache"
              zig build -Doptimize=small -Dversion=${version} --prefix "$out"
              runHook postInstall
            '';

            meta = with pkgs.lib; {
              description = "A coding agent in one native binary";
              homepage = "https://github.com/egoist/oi";
              license = licenses.mit;
              mainProgram = "oi";
              platforms = platforms.unix;
            };
          };

          default = self.packages.${pkgs.stdenv.hostPlatform.system}.oi;
        });

      apps = forAllSystems ({ system, ... }: {
        oi = {
          type = "app";
          program = "${self.packages.${system}.oi}/bin/oi";
          meta.description = "A coding agent in one native binary";
        };
        default = self.apps.${system}.oi;
      });

      overlays.default = final: _prev: {
        oi = self.packages.${final.stdenv.hostPlatform.system}.oi;
      };

      devShells = forAllSystems ({ pkgs, ... }:
        let
          zigPkg = pkgs.zig_0_17 or pkgs.zig;
        in
        {
          default = pkgs.mkShell {
            packages = [
              zigPkg
              pkgs.bun
              pkgs.sqlite
              pkgs.python3
              pkgs.curl
            ];
          };
        });
    };
}
