{
  description = "FreshWarden — pure open-source Bitwarden / Vaultwarden client";

  nixConfig = {
    extra-substituters = [ "https://yswtrue.cachix.org" ];
    extra-trusted-public-keys = [
      "yswtrue.cachix.org-1:gj0rqNfoUDXMNPgM/zMxaFb+rvqwPbiUs9Wj4CZZr0U="
    ];
  };

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          freshwarden = pkgs.callPackage ./nix/package.nix { };
        in
        {
          inherit freshwarden;
          default = freshwarden;
        }
      );

      overlays.default = final: _prev: {
        freshwarden = final.callPackage ./nix/package.nix { };
      };
    };
}
