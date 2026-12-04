module example.com/acme/app

go 1.27.0

require example.com/acme/fresh v1.3.0

require (
	example.com/acme/aged v2.1.0
	example.com/acme/lib v1.0.0 // indirect
)

replace (
	example.com/acme/other v0.1.0 => ./other
)
