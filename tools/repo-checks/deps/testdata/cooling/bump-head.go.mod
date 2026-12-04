module example.com/acme/app

go 1.27.0

require(
	example.com/acme/bumped v1.1.0
	example.com/acme/lib v1.0.0
)

replace example.com/acme/lib => example.com/acme/fork v0.0.1
