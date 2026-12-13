# The bundled terraform ruleset needs no `tflint --init` or network.
plugin "terraform" {
  enabled = true
  preset  = "all"
}
