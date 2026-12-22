source "https://rubygems.org"

git_source(:github) {|repo_name| "https://github.com/#{repo_name}" }

# Specify your gem's dependencies in omniauth-keycloak.gemspec
gemspec

# CI also tests older versions, for example TEST_GEMS='omniauth-oauth2 ~> 1.7.1'
ENV['TEST_GEMS'].to_s.split(',').each { |spec| gem(*spec.split(' ', 2)) }
