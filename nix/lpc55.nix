# lpc55-host: the `lpc55` tool that talks to the LPC55 ROM bootloader.
# https://github.com/lpc55/lpc55-host (not in nixpkgs)
{ lib, rustPlatform, fetchCrate, pkg-config, udev }:

rustPlatform.buildRustPackage rec {
  pname = "lpc55";
  version = "0.2.1";

  src = fetchCrate {
    inherit pname version;
    hash = "sha256-Z03Co1XwrmKjxVMEaB8sCZzv6eaJLvot3tjDltHBRI8=";
  };

  cargoHash = "sha256-TqSFqaj6k266Mh5wCf5fKuo9OK8PWHh28Onjhse3fB4=";

  nativeBuildInputs = [ pkg-config ];
  # hidapi's hidraw backend links libudev
  buildInputs = [ udev ];

  # The tests want a device or network access.
  doCheck = false;

  meta = {
    description = "Host-side tooling to interact with LPC55 chips via the ROM bootloader";
    homepage = "https://github.com/lpc55/lpc55-host";
    license = with lib.licenses; [ asl20 mit ];
    mainProgram = "lpc55";
    platforms = lib.platforms.linux;
  };
}
