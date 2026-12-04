# Fixture repositories for `RepoIdentity`

Each directory is a work tree. `repo_test.go` copies the whole folder to a temporary directory and
renames every `_git` to `.git`, because git does not store a path named `.git`. In file contents
`{{root}}` stands for the root of the copy: git writes an absolute `gitdir:` path for a linked work
tree.

Hosts and organisations are placeholders (`acme`, `example.com`). The userinfo in
`https-credentials` is the example of guard-classification §5, not a credential.
