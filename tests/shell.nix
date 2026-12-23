let
  sources = import ../npins;
  pkgs = import sources.nixpkgs { };
in
pkgs.mkShell {
  packages = with pkgs; [
    cargo
    clippy
    coreutils
    dbus
    python3
    rustc
    rustfmt
  ] ++ [
    (python3.withPackages (pythonPackages: [
      pythonPackages.dbus-next
    ]))
  ];
}
