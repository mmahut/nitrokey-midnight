{
  description = "Midnight signing firmware for the Nitrokey 3 (see docs/midnight.md)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "aarch64-linux" "x86_64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        lpc55 = pkgs.callPackage ./nix/lpc55.nix { };
        default = lpc55;
      });

      devShells = forAllSystems (pkgs: {
        # rustup reads rust-toolchain.toml and fetches the pinned toolchain and targets.
        default = pkgs.mkShell {
          name = "nk3-midnight";
          nativeBuildInputs = with pkgs; [
            self.packages.${pkgs.stdenv.hostPlatform.system}.lpc55
            rustup
            flip-link
            gcc-arm-embedded
            gcc
            git
            gnumake
            llvmPackages.clang
            pkg-config
            pynitrokey
            usbutils
            (python3.withPackages (ps: with ps; [ toml ]))
          ];

          LIBCLANG_PATH = "${pkgs.llvmPackages.libclang.lib}/lib";
          TARGET_CC = "arm-none-eabi-gcc";
        };
      });
    };
}
