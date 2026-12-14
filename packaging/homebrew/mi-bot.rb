# Homebrew formula for mi. Lives in a tap (e.g. mi-bot/homebrew-tap) once 0.1.0 is on PyPI:
#   brew install mi-bot/tap/mi-bot
# At each release, set `url` to the PyPI sdist and `sha256` to its digest
# (`curl -sL <url> | shasum -a 256`). mi has no runtime dependencies, so no resources.
class MiBot < Formula
  include Language::Python::Virtualenv

  desc "Local subagent that AI agents hand sensitive tasks to"
  homepage "https://github.com/TheRaLabs/mi"
  url "https://files.pythonhosted.org/packages/source/m/mi-bot/mi_bot-0.1.0.tar.gz"
  sha256 "REPLACE_WITH_SDIST_SHA256_AT_RELEASE"
  license "Apache-2.0"

  depends_on "python@3.13"

  def install
    virtualenv_install_with_resources
  end

  def caveats
    <<~EOS
      Run `mi init` to detect your hardware, download a verified local model and print
      the MCP setup for your agent. Nothing is downloaded until you do.
    EOS
  end

  test do
    assert_match "mi 0.1.0", shell_output("#{bin}/mi --version")
    assert_match "tier 1:", shell_output("#{bin}/mi models list")
  end
end
