#!/bin/sh
# Deploy script of the emit-policy fixture.
set -eu
terraform init
terraform apply -auto-approve -var "token={{secret:github_token:2}}"
npm publish --access public
echo done
